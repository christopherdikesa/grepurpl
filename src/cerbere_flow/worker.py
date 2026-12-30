"""Audit worker: takes queued jobs from PostgreSQL and runs the static pipeline.

The worker is the only component that fetches or extracts customer source. It never
executes that source. Run it on a host separate from the API, with no credentials
other than the database DSN (and optionally a read-only GITHUB_TOKEN). To scan private
repositories, also give it the three GITHUB_APP_* settings; it only mints tokens that
read the contents of one repository connected by the job's owner.

    CERBERE_DATABASE_URL=postgresql://... cerbere-worker --rules rules/semgrep.yml
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol
from uuid import UUID

from cerbere_flow import ownership
from cerbere_flow.audit import (
    AuditReport,
    audit_domain,
    audit_public_repository,
    audit_repository_and_domain,
    audit_zip_archive,
)
from cerbere_flow.github_app import GitHubAppConfig, read_only_token
from cerbere_flow.github_installation_store import GitHubInstallationStore
from cerbere_flow.jobs import AuditJob
from cerbere_flow.platform_store import PostgresPlatformStore
from cerbere_flow.repository import parse_public_github_url

LOGGER = logging.getLogger("cerbere.worker")


class JobStore(Protocol):
    def get_claim(self, actor_id: str, kind: str, target: str) -> dict[str, Any] | None: ...
    def claim_next_job(self) -> AuditJob | None: ...
    def complete_job(self, audit_id: UUID, report: AuditReport) -> None: ...
    def fail_job(self, audit_id: UUID, error: str) -> None: ...
    def recover_stale_jobs(
        self, *, older_than_seconds: int = ..., max_attempts: int = ...
    ) -> tuple[int, int]: ...


def public_error(exc: Exception) -> str:
    """User-facing failure reason. Internal details stay in the server log only."""
    if isinstance(exc, (ValueError, RuntimeError)):
        # Our own validation/fetch errors: written to be shown to the user.
        return str(exc)[:300] or "Audit failed"
    return f"Internal error while auditing ({exc.__class__.__name__})"


TokenResolver = Callable[[str, str], str | None]


def private_repository_token(dsn: str, github: GitHubAppConfig) -> TokenResolver:
    """Read-only token for a private repository the job's owner connected through GitHub."""
    store = GitHubInstallationStore(dsn)

    def resolve(actor_id: str, url: str) -> str | None:
        repository = parse_public_github_url(url)
        linked = store.find_repository(actor_id, repository.full_name)
        if linked is None or not linked["private"]:
            return None
        return read_only_token(github, repository.full_name, int(linked["installation_id"]))

    return resolve


def _run_audit(
    job: AuditJob,
    rules_path: Path,
    workspace_parent: Path | None,
    resolve_token: TokenResolver | None = None,
) -> AuditReport:
    def access(url: str) -> dict[str, str]:
        token = resolve_token(job.actor_id, url) if resolve_token else None
        return {"token": token} if token else {}

    if job.source_kind == "github":
        if not job.source_ref:
            raise ValueError("Queued GitHub audit has no repository URL")
        return audit_public_repository(
            job.source_ref,
            rules_path=rules_path,
            workspace_parent=workspace_parent,
            engines=job.engines,
            **access(job.source_ref),
        )
    if job.source_kind == "github_domain":
        if not job.source_ref:
            raise ValueError("Queued combined audit has no source targets")
        try:
            targets = json.loads(job.source_ref)
        except json.JSONDecodeError as exc:
            raise ValueError("Queued combined audit targets are invalid") from exc
        if not isinstance(targets, dict):
            raise ValueError("Queued combined audit targets are invalid")
        repository_url = targets.get("repository_url")
        domain_url = targets.get("domain_url")
        if not isinstance(repository_url, str) or not isinstance(domain_url, str):
            raise ValueError("Queued combined audit is missing a repository or domain URL")
        return audit_repository_and_domain(
            repository_url,
            domain_url,
            rules_path=rules_path,
            workspace_parent=workspace_parent,
            engines=job.engines,
            **access(repository_url),
        )
    if job.source_kind == "domain":
        if not job.source_ref:
            raise ValueError("Queued domain audit has no URL")
        return audit_domain(job.source_ref)
    if job.source_kind == "zip":
        if not job.upload_path:
            raise ValueError("Queued archive audit has no uploaded file")
        return audit_zip_archive(
            Path(job.upload_path),
            rules_path=rules_path,
            workspace_parent=workspace_parent,
            engines=job.engines,
        )
    raise ValueError(f"Unsupported source kind: {job.source_kind}")


def _require_ownership(store: JobStore, job: AuditJob) -> None:
    """Re-check domain control immediately before scanning; ownership can change."""
    if job.source_kind not in {"domain", "github_domain"}:
        return
    source = job.source_ref or ""
    if job.source_kind == "github_domain":
        try:
            targets = json.loads(source)
        except json.JSONDecodeError as exc:
            raise ValueError("Queued combined audit targets are invalid") from exc
        source = targets.get("domain_url", "") if isinstance(targets, dict) else ""
    host = ownership.normalize_target("domain", source)
    claim = store.get_claim(job.actor_id, "domain", host)
    if claim is None or claim.get("verified_at") is None or not ownership.check(
        "domain", host, claim["token"]
    ):
        raise ValueError("Domain ownership could not be verified")


def process_next_job(
    store: JobStore,
    *,
    rules_path: Path,
    workspace_parent: Path | None = None,
    resolve_token: TokenResolver | None = None,
) -> bool:
    """Run at most one queued job. Returns False when the queue is empty."""
    job = store.claim_next_job()
    if job is None:
        return False
    try:
        _require_ownership(store, job)
        report = _run_audit(job, rules_path, workspace_parent, resolve_token)
        store.complete_job(job.audit_id, report)
        LOGGER.info("audit %s completed", job.audit_id)
    except Exception as exc:  # a single bad job must never kill the worker
        LOGGER.exception("audit %s failed", job.audit_id)
        store.fail_job(job.audit_id, public_error(exc))
    finally:
        # Customer uploads are deleted as soon as the job ends, whatever the outcome.
        if job.upload_path:
            try:
                Path(job.upload_path).unlink(missing_ok=True)
            except OSError:
                LOGGER.warning("could not delete upload for audit %s", job.audit_id)
    return True


def run_worker(
    store: JobStore,
    *,
    rules_path: Path,
    workspace_parent: Path | None = None,
    poll_seconds: float = 2.0,
    stale_after_seconds: int = 1800,
    once: bool = False,
    stop: threading.Event | None = None,
    resolve_token: TokenResolver | None = None,
) -> int:
    """Process jobs until stopped (or until the queue is empty with once=True).

    Returns the number of jobs processed.
    """
    stopper = stop or threading.Event()
    processed = 0
    last_recovery = float("-inf")
    while not stopper.is_set():
        if time.monotonic() - last_recovery > 60:
            try:
                requeued, failed = store.recover_stale_jobs(
                    older_than_seconds=stale_after_seconds
                )
                if requeued or failed:
                    LOGGER.warning("recovered stale jobs: %s requeued, %s failed", requeued, failed)
            except Exception:
                LOGGER.exception("stale-job recovery failed")
            last_recovery = time.monotonic()
        try:
            handled = process_next_job(
                store,
                rules_path=rules_path,
                workspace_parent=workspace_parent,
                resolve_token=resolve_token,
            )
        except Exception:
            LOGGER.exception("worker iteration failed")
            handled = False
        if handled:
            processed += 1
            continue
        if once:
            break
        stopper.wait(poll_seconds)
    return processed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cerbere-worker", description=__doc__.split("\n", 1)[0])
    parser.add_argument("--rules", type=Path, default=Path("rules/semgrep.yml"))
    parser.add_argument(
        "--workspace-dir", type=Path, help="Parent directory for temporary workspaces"
    )
    parser.add_argument("--poll", type=float, default=2.0, help="Seconds between queue polls")
    parser.add_argument(
        "--stale-after", type=int, default=1800,
        help="Seconds before a running job is recovered",
    )
    parser.add_argument("--once", action="store_true", help="Drain the queue, then exit")
    args = parser.parse_args(argv)

    dsn = os.environ.get("CERBERE_DATABASE_URL", "")
    if not dsn.strip():
        print("cerbere-worker: set CERBERE_DATABASE_URL", file=sys.stderr)
        return 1
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    github = GitHubAppConfig.from_env(dict(os.environ))
    processed = run_worker(
        PostgresPlatformStore(dsn),
        rules_path=args.rules,
        workspace_parent=args.workspace_dir,
        poll_seconds=args.poll,
        stale_after_seconds=args.stale_after,
        once=args.once,
        stop=stop,
        resolve_token=private_repository_token(dsn, github) if github else None,
    )
    LOGGER.info("worker stopped after %s job(s)", processed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
