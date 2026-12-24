from __future__ import annotations

import io
import runpy
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cerbere_flow.runner import _drain_bounded, run_sql_injection_validation
from cerbere_flow.validation import AuthorizationGrant, ValidationStatus

HARNESS = Path(__file__).parents[1] / "harness" / "cerbere_harness.py"
IMAGE = "ghcr.io/cerbere/sql-harness@sha256:" + "a" * 64
DIGEST = "sha256:" + "a" * 64


def test_control_harness_reproduces_vulnerable_and_parameterized_cases() -> None:
    module = runpy.run_path(str(HARNESS))
    assert module["run_baseline"]() == "vulnerable"
    assert module["run_patched"]() == "blocked"


def test_runner_rejects_missing_authorization_before_starting_docker(
    tmp_path: Path, monkeypatch,
) -> None:
    def forbidden_popen(*args, **kwargs):
        raise AssertionError("Docker must not start without explicit authorization")

    monkeypatch.setattr("cerbere_flow.runner.subprocess.Popen", forbidden_popen)
    grant = AuthorizationGrant(
        repository="owner/project",
        commit_sha="a" * 40,
        scenario="sql-injection",
        approved_by="",
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
        authorized=True,
    )
    result = run_sql_injection_validation(
        image=IMAGE,
        workspace=tmp_path,
        repository="owner/project",
        commit_sha="a" * 40,
        grant=grant,
        harness_digest=DIGEST,
    )
    assert result.status is ValidationStatus.INDETERMINATE
    assert "approver" in result.reason


def test_runner_rejects_image_digest_mismatch_before_starting_docker(
    tmp_path: Path, monkeypatch,
) -> None:
    def forbidden_popen(*args, **kwargs):
        raise AssertionError("Docker must not start with a mismatched harness digest")

    monkeypatch.setattr("cerbere_flow.runner.subprocess.Popen", forbidden_popen)
    grant = AuthorizationGrant(
        repository="owner/project",
        commit_sha="a" * 40,
        scenario="sql-injection",
        approved_by="security-owner",
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
        authorized=True,
    )
    result = run_sql_injection_validation(
        image=IMAGE,
        workspace=tmp_path,
        repository="owner/project",
        commit_sha="a" * 40,
        grant=grant,
        harness_digest="sha256:" + "b" * 64,
    )
    assert result.status is ValidationStatus.INDETERMINATE
    assert "does not match" in result.reason


def test_runner_output_capture_is_bounded() -> None:
    overflow = threading.Event()
    chunks: list[bytes] = []
    _drain_bounded(io.BytesIO(b"x" * 32), 16, overflow, chunks)
    assert b"".join(chunks) == b"x" * 16
    assert overflow.is_set()



def test_runner_refuses_rootful_docker_daemon_before_container_start(
    tmp_path: Path, monkeypatch,
) -> None:
    import subprocess

    def rootful_info(*args, **kwargs):
        return subprocess.CompletedProcess(
            args=args[0],
            returncode=0,
            stdout='["name=seccomp,profile=builtin"]',
            stderr="",
        )

    def forbidden_popen(*args, **kwargs):
        raise AssertionError("A rootful Docker daemon must never launch the harness")

    monkeypatch.setattr("cerbere_flow.runner.subprocess.run", rootful_info)
    monkeypatch.setattr("cerbere_flow.runner.subprocess.Popen", forbidden_popen)
    grant = AuthorizationGrant(
        repository="owner/project",
        commit_sha="a" * 40,
        scenario="sql-injection",
        approved_by="security-owner",
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
        authorized=True,
    )
    result = run_sql_injection_validation(
        image=IMAGE,
        workspace=tmp_path,
        repository="owner/project",
        commit_sha="a" * 40,
        grant=grant,
        harness_digest=DIGEST,
    )
    assert result.status is ValidationStatus.INDETERMINATE
    assert "rootless" in result.reason.lower()


def test_runner_accepts_rootless_daemon_preflight(
    tmp_path: Path, monkeypatch,
) -> None:
    import subprocess

    def rootless_info(*args, **kwargs):
        return subprocess.CompletedProcess(
            args=args[0],
            returncode=0,
            stdout='["name=seccomp,profile=builtin", "name=rootless"]',
            stderr="",
        )

    def forbidden_popen(*args, **kwargs):
        raise OSError("simulated Docker launch failure after successful preflight")

    monkeypatch.setattr("cerbere_flow.runner.subprocess.run", rootless_info)
    monkeypatch.setattr("cerbere_flow.runner.subprocess.Popen", forbidden_popen)
    grant = AuthorizationGrant(
        repository="owner/project",
        commit_sha="a" * 40,
        scenario="sql-injection",
        approved_by="security-owner",
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
        authorized=True,
    )
    result = run_sql_injection_validation(
        image=IMAGE,
        workspace=tmp_path,
        repository="owner/project",
        commit_sha="a" * 40,
        grant=grant,
        harness_digest=DIGEST,
    )
    assert result.status is ValidationStatus.INDETERMINATE
    assert "execution or report failure" in result.reason.lower()
