"""Safe adapters for external static-analysis tools.

The repository itself is never executed. The caller must provide an already
isolated workspace and pinned tool binaries. Tool execution is time- and
output-bounded; no network access is requested by this adapter.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cerbere_flow.models import Evidence, Finding, FindingStatus, Severity

SEVERITY_MAP = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.INFO,
}


def _as_dict(value: object) -> dict[str, Any]:
    """Return a mapping only when the JSON value is an object."""
    if isinstance(value, dict):
        return value
    return {}


@dataclass(frozen=True, slots=True)
class EngineResult:
    engine: str
    version: str
    status: str
    findings: tuple[Finding, ...]
    error: str | None = None
    duration_seconds: float | None = None


def _run_json_command(
    command: list[str],
    *,
    cwd: Path,
    timeout_seconds: int,
    max_output_bytes: int = 10_000_000,
) -> tuple[int, dict[str, Any]]:
    completed = subprocess.run(
        command,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout_seconds,
        check=False,
        shell=False,
        env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/tmp"},
    )
    if len(completed.stdout) > max_output_bytes:
        raise ValueError("Analyzer output exceeded configured size limit")
    try:
        payload = json.loads(completed.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Analyzer returned invalid JSON") from exc
    if not isinstance(payload, dict):
        raise ValueError("Analyzer JSON root must be an object")
    return completed.returncode, payload


def run_semgrep(
    root: Path,
    *,
    commit_sha: str,
    config_path: Path,
    timeout_seconds: int = 120,
    scanner_version: str = "unknown",
) -> EngineResult:
    """Run Semgrep against local rules only; no remote rule downloads."""
    if not root.is_dir() or not config_path.is_file():
        raise ValueError("Workspace and local Semgrep config must exist")
    command = [
        "semgrep", "scan", "--json", "--config", str(config_path),
        "--metrics=off", "--disable-version-check", "--no-git-ignore",
        "--quiet", str(root),
    ]
    try:
        code, payload = _run_json_command(
            command, cwd=root, timeout_seconds=timeout_seconds
        )
    except FileNotFoundError:
        return EngineResult("semgrep", scanner_version, "unavailable", (), "Semgrep not installed")
    except subprocess.TimeoutExpired:
        return EngineResult("semgrep", scanner_version, "timeout", (), "Semgrep timed out")
    except ValueError as exc:
        return EngineResult("semgrep", scanner_version, "error", (), str(exc))

    raw_results = payload.get("results", [])
    if not isinstance(raw_results, list):
        return EngineResult("semgrep", scanner_version, "error", (), "Invalid results array")
    findings: list[Finding] = []
    for item in raw_results:
        if not isinstance(item, dict):
            continue
        extra = _as_dict(item.get("extra"))
        metadata = _as_dict(extra.get("metadata"))
        raw_severity = str(extra.get("severity", "UNKNOWN")).upper()
        severity = SEVERITY_MAP.get(raw_severity, Severity.UNKNOWN)
        path = str(item.get("path", ""))
        start = _as_dict(item.get("start"))
        end = _as_dict(item.get("end"))
        line = start.get("line") if isinstance(start.get("line"), int) else None
        end_line = end.get("line") if isinstance(end.get("line"), int) else None
        check_id = str(item.get("check_id", "unknown"))
        message = str(extra.get("message", "Semgrep finding"))
        evidence_text = json.dumps(item, sort_keys=True, ensure_ascii=False)
        evidence_hash = "sha256:" + hashlib.sha256(evidence_text.encode()).hexdigest()
        findings.append(Finding(
            finding_id=evidence_hash,
            title=check_id,
            severity=severity,
            status=FindingStatus.DETECTED,
            description=message,
            evidence=Evidence(
                source="semgrep", rule_id=check_id,
                scanner_version=scanner_version, commit_sha=commit_sha,
                evidence_hash=evidence_hash, file_path=path,
                start_line=line, end_line=end_line,
            ),
            cwe_ids=tuple(str(x) for x in metadata.get("cwe", []) if isinstance(x, str)),
        ))
    status = "success" if code in (0, 1) else "partial_failure"
    return EngineResult("semgrep", scanner_version, status, tuple(findings))


def run_trivy_filesystem(
    root: Path,
    *,
    commit_sha: str,
    timeout_seconds: int = 180,
    scanner_version: str = "unknown",
) -> EngineResult:
    """Run Trivy filesystem vulnerability scan; package code is not executed."""
    if not root.is_dir():
        raise ValueError("Workspace must exist")
    command = [
        "trivy", "fs", "--format", "json", "--scanners", "vuln",
        "--skip-dirs", ".git,node_modules,.venv,venv",
        "--offline-scan", "--skip-db-update", str(root),
    ]
    try:
        code, payload = _run_json_command(
            command, cwd=root, timeout_seconds=timeout_seconds
        )
    except FileNotFoundError:
        return EngineResult("trivy", scanner_version, "unavailable", (), "Trivy not installed")
    except subprocess.TimeoutExpired:
        return EngineResult("trivy", scanner_version, "timeout", (), "Trivy timed out")
    except ValueError as exc:
        return EngineResult("trivy", scanner_version, "error", (), str(exc))

    raw_targets = payload.get("Results")
    if not isinstance(raw_targets, list):
        return EngineResult(
            "trivy", scanner_version, "error", (),
            "Invalid or missing Results array",
        )

    findings: list[Finding] = []
    for target in raw_targets:
        if not isinstance(target, dict):
            continue
        target_name = str(target.get("Target", "unknown"))
        raw_vulnerabilities = target.get("Vulnerabilities")
        if not isinstance(raw_vulnerabilities, list):
            continue
        for item in raw_vulnerabilities:
            if not isinstance(item, dict):
                continue
            vuln_id = str(item.get("VulnerabilityID", "unknown"))
            severity = Severity.__members__.get(
                str(item.get("Severity", "UNKNOWN")).upper(), Severity.UNKNOWN
            )
            evidence_hash = "sha256:" + hashlib.sha256(
                json.dumps(item, sort_keys=True).encode()
            ).hexdigest()
            findings.append(Finding(
                finding_id=evidence_hash,
                title=vuln_id,
                severity=severity,
                status=FindingStatus.DETECTED,
                description=str(item.get("Title") or item.get("Description") or ""),
                evidence=Evidence(
                    source="trivy", rule_id=vuln_id, scanner_version=scanner_version,
                    commit_sha=commit_sha, evidence_hash=evidence_hash,
                    file_path=target_name,
                ),
                cwe_ids=tuple(str(x) for x in item.get("CweIDs", []) or []),
            ))
    return EngineResult(
        "trivy", scanner_version,
        "success" if code == 0 else "partial_failure",
        tuple(findings),
    )
