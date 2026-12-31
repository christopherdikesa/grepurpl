from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import cerbere_flow.remediation_worker as worker
from cerbere_flow.github_app import GitHubAppConfig


class JobsFake:
    def __init__(self) -> None:
        self.job: dict[str, Any] | None = {
            "id": uuid4(),
            "audit_id": uuid4(),
            "actor_id": "tenant-a",
        }
        self.completed: dict[str, Any] | None = None
        self.failed: str | None = None

    def claim_next(self) -> dict[str, Any] | None:
        job, self.job = self.job, None
        return job

    def complete(self, job_id: Any, result: dict[str, Any]) -> None:
        self.completed = result

    def fail(self, job_id: Any, error: str) -> None:
        self.failed = error


class AuditsFake:
    def __init__(self, commit_sha: str = "abc123") -> None:
        self.commit_sha = commit_sha

    def get_remediation_source(self, audit_id: Any, *, actor_id: str) -> dict[str, Any]:
        return {
            "source_kind": "github",
            "source_ref": "https://github.com/octo/demo",
            "commit_sha": self.commit_sha,
            "engines": ["semgrep"],
        }

    def list_findings(self, audit_id: Any, *, actor_id: str) -> list[dict[str, Any]]:
        return [{
            "finding_id": "demo-vuln",
            "package": "demo",
            "installed_version": "1.0",
            "fixed_versions": ["1.1"],
            "evidence": {
                "source": "trivy",
                "file_path": "requirements.txt",
                "fingerprint": "demo-fingerprint",
            },
        }]


def setup_worker(monkeypatch, tmp_path: Path, *, ready: bool = True):
    jobs = JobsFake()
    audits = AuditsFake()
    rules = tmp_path / "rules.yml"
    rules.write_text("rules: []", encoding="utf-8")
    monkeypatch.setattr(
        worker, "get_repository_installation",
        lambda *_: {"id": 123, "account": {"login": "octo"}},
    )
    monkeypatch.setattr(
        worker, "check_installation_repository",
        lambda *_: {
            "permissions": {"contents": "write", "pull_requests": "write"},
            "_installation_token": "installation-token",
        },
    )
    monkeypatch.setattr(
        worker, "fetch_public_repository",
        lambda repository, checkout, **kwargs: (
            checkout.mkdir(parents=True) or SimpleNamespace(commit_sha="abc123")
        ),
    )
    monkeypatch.setattr(
        worker, "remediate_directory",
        lambda *args, **kwargs: SimpleNamespace(
            ready_for_pr=ready,
            reasons_not_ready=("not safe",) if not ready else (),
            proposal=SimpleNamespace(applied=(
                (
                    SimpleNamespace(
                        package="demo",
                        from_version="1.0",
                        to_version="1.1",
                        file="requirements.txt",
                    ),
                )
                if ready else ()
            )),
        ),
    )
    monkeypatch.setattr(
        worker, "open_pull_request",
        lambda *args, **kwargs: SimpleNamespace(
            url="https://github.com/octo/demo/pull/12", number=12,
            branch="cerbere/fix-demo", draft=True
        ),
    )
    return jobs, audits, rules


def test_remediation_worker_completes_verified_draft_pr(monkeypatch, tmp_path: Path) -> None:
    jobs, audits, rules = setup_worker(monkeypatch, tmp_path)
    handled = worker.process_next_job(
        jobs, audits, github=GitHubAppConfig("123", "private-key", "grepurpl"),
        rules_path=rules, workspace_parent=tmp_path,
    )
    assert handled is True
    assert jobs.failed is None
    assert jobs.completed is not None
    assert jobs.completed["pull_request_url"] == "https://github.com/octo/demo/pull/12"
    assert jobs.completed["draft"] is True
    assert jobs.completed["applied_fixes"][0]["package"] == "demo"


def test_remediation_worker_never_opens_pr_when_no_fix_is_available(
    monkeypatch, tmp_path: Path
) -> None:
    jobs, audits, rules = setup_worker(monkeypatch, tmp_path, ready=False)
    called = {"pr": False}
    monkeypatch.setattr(
        worker, "open_pull_request",
        lambda *args, **kwargs: called.update(pr=True),
    )
    worker.process_next_job(
        jobs, audits, github=GitHubAppConfig("123", "private-key", "grepurpl"),
        rules_path=rules, workspace_parent=tmp_path,
    )
    assert jobs.completed is None
    assert jobs.failed == "not safe"
    assert called["pr"] is False


def test_remediation_worker_verifies_the_current_repository_snapshot(
    monkeypatch, tmp_path: Path
) -> None:
    jobs, audits, rules = setup_worker(monkeypatch, tmp_path)
    monkeypatch.setattr(
        worker, "fetch_public_repository",
        lambda *args, **kwargs: SimpleNamespace(commit_sha="new-commit"),
    )
    handled = worker.process_next_job(
        jobs, audits, github=GitHubAppConfig("123", "private-key", "grepurpl"),
        rules_path=rules, workspace_parent=tmp_path,
    )
    assert handled is True
    assert jobs.completed is not None
    assert jobs.failed is None


def test_remediation_worker_reports_a_passed_post_fix_audit(monkeypatch, tmp_path: Path) -> None:
    jobs, audits, rules = setup_worker(monkeypatch, tmp_path)
    worker.process_next_job(
        jobs, audits, github=GitHubAppConfig("123", "private-key", "grepurpl"),
        rules_path=rules, workspace_parent=tmp_path,
    )
    assert jobs.completed is not None
    assert jobs.completed["post_fix_audit"] == "passed"
