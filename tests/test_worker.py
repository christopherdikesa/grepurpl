from __future__ import annotations

import threading
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest

import cerbere_flow.worker as worker
from cerbere_flow.jobs import AuditJob

RULES = Path("rules.yml")


class QueueFake:
    def __init__(self, jobs: list[AuditJob]) -> None:
        self.queue = list(jobs)
        self.completed: dict[UUID, Any] = {}
        self.failed: dict[UUID, str] = {}
        self.recovered = 0

    def get_claim(self, actor_id: str, kind: str, target: str) -> dict[str, Any]:
        return {"token": "test-token", "verified_at": "now"}

    def claim_next_job(self) -> AuditJob | None:
        return self.queue.pop(0) if self.queue else None

    def complete_job(self, audit_id: UUID, report: Any) -> None:
        self.completed[audit_id] = report

    def fail_job(self, audit_id: UUID, error: str) -> None:
        self.failed[audit_id] = error

    def recover_stale_jobs(self, **kwargs: Any) -> tuple[int, int]:
        self.recovered += 1
        return 0, 0


def job(kind: str = "github", **kwargs: Any) -> AuditJob:
    values: dict[str, Any] = {
        "audit_id": uuid4(), "actor_id": "tenant-a", "source_kind": kind,
        "source_ref": "https://github.com/octo/demo" if kind == "github" else None,
        "upload_path": None, "engines": ("semgrep",),
    }
    values.update(kwargs)
    return AuditJob(**values)


def test_empty_queue_returns_false() -> None:
    assert worker.process_next_job(QueueFake([]), rules_path=RULES) is False


def test_github_job_completes_with_the_requested_engines(monkeypatch) -> None:
    seen: dict[str, Any] = {}

    def fake_audit(url: str, **kwargs: Any) -> str:
        seen.update(url=url, **kwargs)
        return "REPORT"

    monkeypatch.setattr(worker, "audit_public_repository", fake_audit)
    queued = job()
    store = QueueFake([queued])
    assert worker.process_next_job(store, rules_path=RULES) is True
    assert store.completed == {queued.audit_id: "REPORT"}
    assert seen["url"] == "https://github.com/octo/demo"
    assert seen["engines"] == ("semgrep",)


def test_combined_job_uses_repository_and_domain_pipeline(monkeypatch) -> None:
    monkeypatch.setattr(worker.ownership, "check", lambda *a: True)
    seen: dict[str, Any] = {}
    def fake_combined(repository_url: str, domain_url: str, **kwargs: Any) -> str:
        seen.update(repository_url=repository_url, domain_url=domain_url, **kwargs)
        return "COMBINED"
    monkeypatch.setattr(worker, "audit_repository_and_domain", fake_combined)
    queued = job(
        "github_domain",
        source_ref='{"repository_url":"https://github.com/octo/demo","domain_url":"https://acme.com/"}',
    )
    store = QueueFake([queued])
    assert worker.process_next_job(store, rules_path=RULES) is True
    assert store.completed[queued.audit_id] == "COMBINED"
    assert seen["repository_url"] == "https://github.com/octo/demo"
    assert seen["domain_url"] == "https://acme.com/"
    assert seen["engines"] == ("semgrep",)


def test_domain_job_uses_domain_audit(monkeypatch) -> None:
    monkeypatch.setattr(worker.ownership, "check", lambda *a: True)
    seen: dict[str, Any] = {}
    def fake_domain(url: str) -> str:
        seen["url"] = url
        return "REPORT"
    monkeypatch.setattr(worker, "audit_domain", fake_domain)
    queued = job("domain", source_ref="https://acme.com/")
    store = QueueFake([queued])
    assert worker.process_next_job(store, rules_path=RULES) is True
    assert seen["url"] == "https://acme.com/"
    assert queued.audit_id in store.completed


def test_zip_job_deletes_the_upload_on_success_and_on_failure(
    monkeypatch, tmp_path: Path
) -> None:
    ok_file, bad_file = tmp_path / "ok.zip", tmp_path / "bad.zip"
    ok_file.write_bytes(b"PK")
    bad_file.write_bytes(b"PK")

    def fake_audit(archive: Path, **kwargs: Any) -> str:
        if archive.name == "bad.zip":
            raise ValueError("File is not a valid ZIP archive")
        return "REPORT"

    monkeypatch.setattr(worker, "audit_zip_archive", fake_audit)
    good = job("zip", upload_path=str(ok_file))
    bad = job("zip", upload_path=str(bad_file))
    store = QueueFake([good, bad])
    worker.process_next_job(store, rules_path=RULES)
    worker.process_next_job(store, rules_path=RULES)
    assert not ok_file.exists() and not bad_file.exists()
    assert good.audit_id in store.completed
    assert store.failed[bad.audit_id] == "File is not a valid ZIP archive"


def test_internal_errors_never_leak_paths_or_details(monkeypatch) -> None:
    def boom(*args: Any, **kwargs: Any) -> str:
        raise OSError("/srv/secret/path/to/workspace: permission denied")

    monkeypatch.setattr(worker, "audit_public_repository", boom)
    queued = job()
    store = QueueFake([queued])
    worker.process_next_job(store, rules_path=RULES)
    message = store.failed[queued.audit_id]
    assert "/srv" not in message and "permission" not in message
    assert message == "Internal error while auditing (OSError)"


def test_runtime_errors_from_our_own_code_are_shown(monkeypatch) -> None:
    def rate_limited(*args: Any, **kwargs: Any) -> str:
        raise RuntimeError("GitHub API returned HTTP 403; set GITHUB_TOKEN")

    monkeypatch.setattr(worker, "audit_public_repository", rate_limited)
    queued = job()
    store = QueueFake([queued])
    worker.process_next_job(store, rules_path=RULES)
    assert "GITHUB_TOKEN" in store.failed[queued.audit_id]


def test_unknown_source_kind_fails_the_job_not_the_worker() -> None:
    queued = job("directory")
    store = QueueFake([queued])
    assert worker.process_next_job(store, rules_path=RULES) is True
    assert "Unsupported source kind" in store.failed[queued.audit_id]


def test_run_worker_once_drains_the_queue(monkeypatch) -> None:
    monkeypatch.setattr(worker, "audit_public_repository", lambda *a, **k: "R")
    store = QueueFake([job(), job(), job()])
    assert worker.run_worker(store, rules_path=RULES, once=True) == 3
    assert len(store.completed) == 3
    assert store.recovered == 1


def test_a_crashing_store_does_not_kill_the_loop(monkeypatch) -> None:
    calls = {"n": 0}
    stop = threading.Event()

    class Flaky(QueueFake):
        def claim_next_job(self) -> AuditJob | None:
            calls["n"] += 1
            if calls["n"] == 1:
                raise ConnectionError("database restarting")
            stop.set()
            return None

    store = Flaky([])
    assert worker.run_worker(store, rules_path=RULES, poll_seconds=0.01, stop=stop) == 0
    assert calls["n"] == 2


def test_public_error_truncates_long_messages() -> None:
    assert len(worker.public_error(ValueError("x" * 1000))) == 300


def test_main_requires_a_database_url(monkeypatch, capsys) -> None:
    monkeypatch.delenv("CERBERE_DATABASE_URL", raising=False)
    assert worker.main(["--once"]) == 1
    assert "CERBERE_DATABASE_URL" in capsys.readouterr().err


@pytest.mark.parametrize("missing", ["CERBERE_OIDC_ISSUER", "CERBERE_DATABASE_URL"])
def test_server_factory_names_the_missing_variable(missing: str) -> None:
    from cerbere_flow.server import create_app_from_env

    env = {
        "CERBERE_DATABASE_URL": "postgresql://x", "CERBERE_OIDC_ISSUER": "https://i/",
        "CERBERE_OIDC_AUDIENCE": "a", "CERBERE_OIDC_JWKS_URL": "https://i/jwks",
    }
    del env[missing]
    with pytest.raises(RuntimeError, match=missing):
        create_app_from_env(env)


def test_domain_job_is_refused_when_ownership_is_lost(monkeypatch) -> None:
    monkeypatch.setattr(worker.ownership, "check", lambda *a: False)
    queued = job("domain", source_ref="https://acme.com/")
    store = QueueFake([queued])
    assert worker.process_next_job(store, rules_path=RULES) is True
    assert queued.audit_id in store.failed
    assert queued.audit_id not in store.completed
