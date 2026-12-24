import json
import signal
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import cerbere_flow.engines as engines
from cerbere_flow.engines import (
    EngineResult,
    parse_semgrep_payload,
    parse_trivy_payload,
    run_semgrep,
    run_trivy_filesystem,
)
from cerbere_flow.models import Severity

SHA = "a" * 40


def _semgrep_item(path: str, line: int = 1) -> dict[str, object]:
    return {
        "check_id": "cerbere.python.eval-exec",
        "path": path,
        "start": {"line": line},
        "end": {"line": line},
        "extra": {"severity": "ERROR", "message": "m", "metadata": {"cwe": ["CWE-95"]}},
    }


def test_missing_semgrep_is_reported_as_unavailable(tmp_path: Path, monkeypatch) -> None:
    def missing_binary(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(engines, "_run_json_command", missing_binary)
    (tmp_path / "rules.yml").write_text("rules: []", encoding="utf-8")
    result = run_semgrep(
        tmp_path, commit_sha=SHA, config_path=tmp_path / "rules.yml", scanner_version="1.0"
    )
    assert result.status == "unavailable"
    assert result.findings == ()


def test_binaries_are_resolved_with_the_callers_path(monkeypatch) -> None:
    """Regression: tools installed in a venv must be found despite the minimal child PATH."""
    monkeypatch.setattr(engines.shutil, "which", lambda name: f"/venv/bin/{name}")
    assert engines._resolve_binary("semgrep") == "/venv/bin/semgrep"
    monkeypatch.setattr(engines.shutil, "which", lambda name: None)
    with pytest.raises(FileNotFoundError):
        engines._resolve_binary("semgrep")


def test_child_environment_is_minimal(monkeypatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "secret")
    env = engines._child_env()
    assert set(env) == {"PATH", "HOME"}


def test_run_raw_stops_process_when_stdout_exceeds_limit(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(engines, "_resolve_binary", lambda name: sys.executable)
    with pytest.raises(ValueError, match="output exceeded"):
        engines._run_raw(
            ["python", "-c", "import sys; sys.stdout.write('x' * 2000000)"],
            cwd=tmp_path,
            timeout_seconds=5,
            max_output_bytes=1024,
            extra_env=None,
        )


def test_run_raw_retains_only_bounded_stderr_tail(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(engines, "_resolve_binary", lambda name: sys.executable)
    code, stdout, detail = engines._run_raw(
        ["python", "-c", "import sys; sys.stderr.write('e' * 20000); print('ok')"],
        cwd=tmp_path,
        timeout_seconds=5,
        max_output_bytes=1024,
        extra_env=None,
    )
    assert code == 0
    assert stdout.replace(b"\r\n", b"\n") == b"ok\n"
    assert len(detail) <= 300
    assert set(detail) == {"e"}


def test_semgrep_paths_are_relative_and_ids_do_not_depend_on_workspace(tmp_path: Path) -> None:
    results = []
    for name in ("ws1", "ws2"):
        root = tmp_path / name
        root.mkdir()
        (root / "app.py").write_text("eval(x)\n", encoding="utf-8")
        payload = {"results": [_semgrep_item(str(root / "app.py"))], "errors": []}
        results.append(parse_semgrep_payload(
            payload, root=root, commit_sha=SHA, scanner_version="1.0"
        ))
    first, second = (r.findings[0] for r in results)
    assert first.evidence.file_path == "app.py"
    assert first.finding_id == second.finding_id  # reproducible across runs
    assert first.severity is Severity.HIGH
    assert first.cwe_ids == ("CWE-95",)


def test_semgrep_fingerprint_survives_line_shifts(tmp_path: Path) -> None:
    counter = iter(range(100))

    def scan(source: str, line: int) -> str:
        root = tmp_path / f"r{next(counter)}"
        root.mkdir()
        (root / "app.py").write_text(source, encoding="utf-8")
        payload = {"results": [_semgrep_item(str(root / "app.py"), line)], "errors": []}
        found = parse_semgrep_payload(payload, root=root, commit_sha=SHA, scanner_version="1")
        return found.findings[0].evidence.fingerprint or ""

    assert scan("eval(x)\n", 1) == scan("import os\n\n\neval(x)\n", 4)
    assert scan("eval(x)\n", 1) != scan("eval(y)\n", 1)


def test_semgrep_errors_make_the_run_a_partial_failure(tmp_path: Path) -> None:
    payload = {"results": [], "errors": [{"type": "SyntaxError"}]}
    result = parse_semgrep_payload(payload, root=tmp_path, commit_sha=SHA, scanner_version="1")
    assert result.status == "partial_failure"
    assert result.error and "1 error" in result.error


def test_semgrep_clean_run_is_success(tmp_path: Path) -> None:
    result = parse_semgrep_payload(
        {"results": [], "errors": []}, root=tmp_path, commit_sha=SHA, scanner_version="1"
    )
    assert result == EngineResult("semgrep", "1", "success", ())


def test_trivy_same_cve_in_two_lockfiles_is_not_a_duplicate() -> None:
    vuln = {"VulnerabilityID": "CVE-2024-0001", "PkgName": "lib", "Severity": "HIGH"}
    payload = {"Results": [
        {"Target": "a/requirements.txt", "Vulnerabilities": [vuln]},
        {"Target": "b/requirements.txt", "Vulnerabilities": [vuln]},
    ]}
    result = parse_trivy_payload(payload, commit_sha=SHA, scanner_version="0.50")
    assert len(result.findings) == 2
    assert len({f.finding_id for f in result.findings}) == 2
    assert result.status == "success"


def test_trivy_fingerprint_ignores_installed_version() -> None:
    def scan(version: str) -> str:
        item = {"VulnerabilityID": "CVE-1", "PkgName": "lib", "InstalledVersion": version}
        payload = {"Results": [{"Target": "requirements.txt", "Vulnerabilities": [item]}]}
        found = parse_trivy_payload(payload, commit_sha=SHA, scanner_version="1")
        return found.findings[0].evidence.fingerprint or ""

    assert scan("1.0") == scan("1.1")


def test_trivy_without_results_and_exit_zero_is_a_clean_scan() -> None:
    result = parse_trivy_payload({}, commit_sha=SHA, scanner_version="1", exit_code=0)
    assert result.status == "success"
    assert result.findings == ()


def test_trivy_without_results_and_nonzero_exit_is_an_error() -> None:
    result = parse_trivy_payload({}, commit_sha=SHA, scanner_version="1", exit_code=1)
    assert result.status == "error"


def test_trivy_uses_configured_cache_dir(tmp_path: Path, monkeypatch) -> None:
    captured: list[list[str]] = []
    cache = tmp_path / "db"
    metadata = cache / "db" / "metadata.json"
    metadata.parent.mkdir(parents=True)
    now = datetime.now(timezone.utc)
    metadata.write_text(json.dumps({
        "Version": 2,
        "UpdatedAt": (now - timedelta(hours=1)).isoformat(),
        "DownloadedAt": (now - timedelta(hours=1)).isoformat(),
        "NextUpdate": (now + timedelta(hours=5)).isoformat(),
    }), encoding="utf-8")

    def fake(command, **kwargs):
        captured.append(command)
        return 0, {}

    monkeypatch.setattr(engines, "_run_json_command", fake)
    result = run_trivy_filesystem(tmp_path, commit_sha=SHA, scanner_version="1", cache_dir=cache)
    assert "--cache-dir" in captured[0]
    assert str(cache) in captured[0]
    assert result.database_version == "2"
    assert result.database_updated_at == (now - timedelta(hours=1)).isoformat()
    assert result.database_next_update == (now + timedelta(hours=5)).isoformat()


def test_trivy_database_missing_metadata_fails_closed(tmp_path: Path) -> None:
    assert "metadata is missing" in (engines._trivy_database_error(tmp_path) or "")


def test_trivy_database_expired_next_update_fails_closed(tmp_path: Path) -> None:
    metadata = tmp_path / "db" / "metadata.json"
    metadata.parent.mkdir()
    now = datetime.now(timezone.utc)
    metadata.write_text(json.dumps({
        "Version": 2,
        "UpdatedAt": (now - timedelta(days=2)).isoformat(),
        "DownloadedAt": (now - timedelta(days=2)).isoformat(),
        "NextUpdate": (now - timedelta(hours=1)).isoformat(),
    }), encoding="utf-8")
    assert "passed NextUpdate" in (engines._trivy_database_error(tmp_path, now=now) or "")


def test_trivy_database_maximum_age_is_enforced(tmp_path: Path) -> None:
    metadata = tmp_path / "db" / "metadata.json"
    metadata.parent.mkdir()
    now = datetime.now(timezone.utc)
    metadata.write_text(json.dumps({
        "Version": 2,
        "UpdatedAt": (now - timedelta(days=4)).isoformat(),
        "DownloadedAt": (now - timedelta(days=4)).isoformat(),
        "NextUpdate": (now + timedelta(days=1)).isoformat(),
    }), encoding="utf-8")
    assert "older than 72 hours" in (engines._trivy_database_error(tmp_path, now=now) or "")


def test_semgrep_malformed_result_records_make_report_partial(tmp_path: Path) -> None:
    payload = {"results": [_semgrep_item("app.py"), None], "errors": []}
    result = parse_semgrep_payload(
        payload, root=tmp_path, commit_sha=SHA, scanner_version="1"
    )
    assert result.status == "partial_failure"
    assert len(result.findings) == 1
    assert result.error and "malformed result" in result.error


def test_semgrep_missing_results_is_not_a_clean_scan(tmp_path: Path) -> None:
    result = parse_semgrep_payload(
        {"errors": []}, root=tmp_path, commit_sha=SHA, scanner_version="1"
    )
    assert result.status == "error"
    assert result.findings == ()


def test_trivy_malformed_records_make_report_partial() -> None:
    payload = {"Results": [
        {"Target": "requirements.txt", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-1", "PkgName": "pkg", "Severity": "HIGH"},
            {"PkgName": "missing-id"},
        ]},
        None,
    ]}
    result = parse_trivy_payload(payload, commit_sha=SHA, scanner_version="1")
    assert result.status == "partial_failure"
    assert len(result.findings) == 1
    assert result.error and "malformed" in result.error


def test_trivy_malformed_cwe_metadata_does_not_corrupt_finding() -> None:
    payload = {"Results": [{
        "Target": "requirements.txt",
        "Vulnerabilities": [{
            "VulnerabilityID": "CVE-1", "PkgName": "pkg",
            "Severity": "HIGH", "CweIDs": "CWE-79",
        }],
    }]}
    result = parse_trivy_payload(payload, commit_sha=SHA, scanner_version="1")
    assert result.status == "success"
    assert result.findings[0].cwe_ids == ()


def test_tool_versions_are_recorded_without_labels() -> None:
    assert engines._clean_version("Version: 0.77.0") == "0.77.0"
    assert engines._clean_version("1.190.0") == "1.190.0"
    assert engines._clean_version("  8.24.2  ") == "8.24.2"
    assert engines._clean_version("") == "unknown"


def test_analyzer_timeout_uses_process_group_kill_on_posix(monkeypatch) -> None:
    if engines.os.name != "posix":
        pytest.skip("POSIX process groups are not available")
    process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        start_new_session=True,
    )
    calls: list[tuple[int, int]] = []
    monkeypatch.setattr(engines.os, "killpg", lambda pid, sig: calls.append((pid, sig)))
    try:
        engines._kill_process_tree(process)
        assert calls == [(process.pid, signal.SIGKILL)]
    finally:
        process.kill()
        process.wait()
