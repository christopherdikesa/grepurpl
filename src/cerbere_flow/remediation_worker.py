"""Background worker for verified GitHub draft-PR remediation jobs.

Run as a dedicated Render Background Worker. It needs the database DSN and
GitHub App credentials, but no OIDC signing/JWKS configuration.
"""
from __future__ import annotations

import argparse
import logging
import os
import signal
import tempfile
import threading
import time
from pathlib import Path

from cerbere_flow.audit import ALL_ENGINES
from cerbere_flow.github import fetch_public_repository
from cerbere_flow.github_app import (
    GitHubAppConfig,
    check_installation_repository,
    get_repository_installation,
)
from cerbere_flow.platform_store import PostgresPlatformStore
from cerbere_flow.pullrequest import open_pull_request
from cerbere_flow.remediate import remediate_directory
from cerbere_flow.remediation_jobs import RemediationJobStore
from cerbere_flow.repository import GitHubRepository, parse_public_github_url

LOGGER = logging.getLogger("cerbere.remediation_worker")


def _error(exc: Exception) -> str:
    if isinstance(exc, (ValueError, RuntimeError)):
        return str(exc)[:500] or "Remediation failed"
    return f"Internal error while preparing remediation ({exc.__class__.__name__})"


def process_next_job(
    jobs: RemediationJobStore,
    audits: PostgresPlatformStore,
    *,
    github: GitHubAppConfig,
    rules_path: Path,
    workspace_parent: Path | None = None,
) -> bool:
    job = jobs.claim_next()
    if job is None:
        return False
    job_id = job["id"]
    audit_id = job["audit_id"]
    actor_id = job["actor_id"]
    heartbeat_stop = threading.Event()

    def keep_alive() -> None:
        while not heartbeat_stop.wait(30):
            try:
                jobs.heartbeat(job_id)
            except Exception:
                LOGGER.exception("could not refresh lease for remediation job %s", job_id)

    heartbeat_thread = threading.Thread(target=keep_alive, daemon=True)
    heartbeat_thread.start()
    try:
        source = audits.get_remediation_source(audit_id, actor_id=actor_id)
        if source is None:
            raise ValueError("Completed audit not found or no longer accessible")
        if source.get("source_kind") != "github" or not isinstance(source.get("source_ref"), str):
            raise ValueError(
                "Automatic pull requests are available only for GitHub repository audits"
            )
        repository = parse_public_github_url(source["source_ref"])
        installation = get_repository_installation(github, repository.full_name)
        if installation is None:
            raise ValueError("GrePurpl is no longer installed for this repository")
        access = check_installation_repository(
            github, repository.full_name, int(installation["id"])
        )
        permissions = access.get("permissions") or {}
        if permissions.get("contents") != "write" or permissions.get("pull_requests") != "write":
            raise ValueError("GitHub App requires Contents: write and Pull requests: write")
        token = access["_installation_token"]
        if not rules_path.is_file():
            raise RuntimeError("GrePurpl remediation rules are not available on this server")
        engines = tuple(source.get("engines") or ALL_ENGINES)
        with tempfile.TemporaryDirectory(dir=workspace_parent) as temporary:
            root = Path(temporary)
            checkout = root / "repository"
            retrieved = fetch_public_repository(
                repository, checkout, token=token, allow_private=True
            )
            # Work from the repository's current default-branch snapshot. The remediation
            # pipeline independently checks current findings, applies fixes in isolation,
            # and verifies the patched copy before any draft PR is opened. A newer commit
            # alone is not a reason to reject the user's remediation request.
            outcome = remediate_directory(
                checkout, rules_path=rules_path, engines=engines, workspace_parent=root
            )
            if not outcome.ready_for_pr:
                reasons = "; ".join(outcome.reasons_not_ready) or (
                    "No safe verified fix is available"
                )
                raise ValueError(reasons)
            pull = open_pull_request(
                GitHubRepository(repository.owner, repository.name), outcome, token=token
            )
        jobs.complete(
            job_id,
            {
                "pull_request_url": pull.url,
                "pull_request_number": pull.number,
                "branch": pull.branch,
                "draft": pull.draft,
                "verified_fixes": [
                    {
                        "package": fix.package,
                        "from_version": fix.from_version,
                        "to_version": fix.to_version,
                        "file": fix.file,
                    }
                    for fix in outcome.verified_fixes
                ],
            },
        )
        LOGGER.info("remediation job %s completed for audit %s", job_id, audit_id)
    except Exception as exc:
        LOGGER.exception("remediation job %s failed for audit %s", job_id, audit_id)
        message = _error(exc)
        jobs.fail(job_id, message)
        # Shown as a red annotation on the GitHub Actions run.
        flat = " ".join(message.split()).replace("%", "%25")
        print(f"::error title=Remediation failed::{flat}", flush=True)
    finally:
        heartbeat_stop.set()
        heartbeat_thread.join(timeout=2)
    return True


def run_worker(
    jobs: RemediationJobStore,
    audits: PostgresPlatformStore,
    *,
    github: GitHubAppConfig,
    rules_path: Path,
    workspace_parent: Path | None = None,
    poll_seconds: float = 2.0,
    stale_after_seconds: int = 1800,
    once: bool = False,
    stop: threading.Event | None = None,
) -> int:
    stopper = stop or threading.Event()
    processed = 0
    last_recovery = float("-inf")
    while not stopper.is_set():
        if time.monotonic() - last_recovery >= 60:
            try:
                queued, failed = jobs.recover_stale(older_than_seconds=stale_after_seconds)
                if queued or failed:
                    LOGGER.warning(
                        "recovered remediation jobs: %s requeued, %s failed", queued, failed
                    )
            except Exception:
                LOGGER.exception("remediation stale-job recovery failed")
            last_recovery = time.monotonic()
        try:
            handled = process_next_job(
                jobs, audits, github=github, rules_path=rules_path,
                workspace_parent=workspace_parent,
            )
        except Exception:
            LOGGER.exception("remediation worker iteration failed")
            handled = False
        if handled:
            processed += 1
            continue
        if once:
            break
        stopper.wait(poll_seconds)
    return processed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument(
        "--rules",
        type=Path,
        default=Path(os.environ.get("GREPURPL_RULES_PATH", "rules/semgrep.yml")),
    )
    parser.add_argument("--workspace-dir", type=Path)
    parser.add_argument("--poll", type=float, default=2.0)
    parser.add_argument("--stale-after", type=int, default=1800)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)
    dsn = os.environ.get("CERBERE_DATABASE_URL", "").strip()
    if not dsn:
        parser.error("CERBERE_DATABASE_URL is required")
    github = GitHubAppConfig.from_env(dict(os.environ))
    if github is None:
        parser.error("GITHUB_APP_ID, GITHUB_APP_PRIVATE_KEY and GITHUB_APP_SLUG are required")
    if args.workspace_dir is not None:
        args.workspace_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    processed = run_worker(
        RemediationJobStore(dsn), PostgresPlatformStore(dsn), github=github,
        rules_path=args.rules, workspace_parent=args.workspace_dir,
        poll_seconds=args.poll, stale_after_seconds=args.stale_after,
        once=args.once, stop=stop,
    )
    LOGGER.info("remediation worker stopped after %s job(s)", processed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
