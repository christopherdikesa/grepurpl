"""Safe adapters for external static-analysis tools.

The repository itself is never executed. The caller must provide an already
isolated workspace and pinned tool binaries. Tool execution is time- and
output-bounded; no network access is requested by this adapter.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, BinaryIO

from cerbere_flow.models import Evidence, Finding, FindingStatus, Severity

SEVERITY_MAP = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.INFO,
}

# Minimal environment handed to analyzers: nothing from the caller's shell
# (tokens, proxies, credentials) leaks into the tool process.
_CHILD_PATH = "/usr/local/bin:/usr/bin:/bin"
TRIVY_CACHE_ENV = "CERBERE_TRIVY_CACHE_DIR"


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
    database_version: str | None = None
    database_updated_at: str | None = None
    database_next_update: str | None = None


def _resolve_binary(name: str) -> str:
    """Locate an analyzer with the *caller's* PATH (venv, pipx, /opt/...).

    The analyzer is then started by absolute path with a minimal environment.
    Raises FileNotFoundError when the tool is not installed.
    """
    found = shutil.which(name)
    if found is None:
        raise FileNotFoundError(name)
    return found


def _child_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {"PATH": _CHILD_PATH, "HOME": "/tmp"}
    if extra:
        env.update(extra)
    return env


def _clean_version(line: str) -> str:
    """'Version: 0.77.0' -> '0.77.0' (Trivy prints a label, others print the bare number)."""
    cleaned = re.sub(r"^\s*version:?\s*", "", line.strip(), flags=re.IGNORECASE)
    return cleaned[:100] or "unknown"


def _tool_version(command: list[str]) -> str:
    """Best-effort exact tool version; output and runtime are bounded."""
    try:
        _, stdout, _ = _run_raw(
            command,
            cwd=Path.cwd(),
            timeout_seconds=20,
            max_output_bytes=4096,
            extra_env=None,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return "unknown"
    lines = stdout.decode("utf-8", "replace").strip().splitlines()
    return lines[0].strip()[:100] if lines else "unknown"


def _kill_process_tree(process: subprocess.Popen[bytes]) -> None:
    """Kill an analyzer and its descendants on POSIX; fall back on direct kill elsewhere."""
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGKILL)
            return
        except ProcessLookupError:
            return
    try:
        process.kill()
    except ProcessLookupError:
        pass


def _run_raw(
    command: list[str],
    *,
    cwd: Path,
    timeout_seconds: int,
    max_output_bytes: int,
    extra_env: dict[str, str] | None,
) -> tuple[int, bytes, str]:
    """Run a tool while bounding captured memory, output and execution time.

    Stdout is capped because it contains the machine-readable report. Stderr is
    drained continuously but only its final 4 KiB are retained for diagnostics.
    Exceeding the stdout cap terminates the child immediately.
    """
    if max_output_bytes < 1:
        raise ValueError("Analyzer output limit must be positive")

    process = subprocess.Popen(
        [_resolve_binary(command[0]), *command[1:]],
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        env=_child_env(extra_env),
        start_new_session=(os.name == "posix"),
    )
    assert process.stdout is not None
    assert process.stderr is not None

    stdout_chunks: list[bytes] = []
    stdout_size = 0
    stderr_tail = bytearray()
    overflow = threading.Event()

    def drain_stdout(stream: BinaryIO) -> None:
        nonlocal stdout_size
        while True:
            chunk = stream.read(64 * 1024)
            if not chunk:
                return
            remaining = max_output_bytes - stdout_size
            if len(chunk) > remaining:
                if remaining:
                    stdout_chunks.append(chunk[:remaining])
                    stdout_size += remaining
                overflow.set()
                _kill_process_tree(process)
                return
            stdout_chunks.append(chunk)
            stdout_size += len(chunk)

    def drain_stderr(stream: BinaryIO) -> None:
        while True:
            chunk = stream.read(64 * 1024)
            if not chunk:
                return
            stderr_tail.extend(chunk)
            if len(stderr_tail) > 4096:
                del stderr_tail[:-4096]

    stdout_thread = threading.Thread(target=drain_stdout, args=(process.stdout,), daemon=True)
    stderr_thread = threading.Thread(target=drain_stderr, args=(process.stderr,), daemon=True)
    stdout_thread.start()
    stderr_thread.start()

    try:
        return_code = process.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        _kill_process_tree(process)
        process.wait()
        stdout_thread.join()
        stderr_thread.join()
        raise

    stdout_thread.join()
    stderr_thread.join()
    if overflow.is_set():
        raise ValueError("Analyzer output exceeded configured size limit")

    detail = stderr_tail.decode("utf-8", "replace").strip()[-300:]
    return return_code, b"".join(stdout_chunks), detail


def _decode_json(stdout: bytes, exit_code: int, detail: str) -> Any:
    try:
        return json.loads(stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        message = "Analyzer returned invalid JSON"
        if detail:
            message += f" (exit {exit_code}): {detail}"
        raise ValueError(message) from exc


def _run_json_command(
    command: list[str],
    *,
    cwd: Path,
    timeout_seconds: int,
    max_output_bytes: int = 10_000_000,
    extra_env: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    code, stdout, detail = _run_raw(
        command, cwd=cwd, timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes, extra_env=extra_env,
    )
    payload = _decode_json(stdout, code, detail)
    if not isinstance(payload, dict):
        raise ValueError("Analyzer JSON root must be an object")
    return code, payload


def _run_json_array_command(
    command: list[str],
    *,
    cwd: Path,
    timeout_seconds: int,
    max_output_bytes: int = 10_000_000,
) -> tuple[int, list[Any]]:
    code, stdout, detail = _run_raw(
        command, cwd=cwd, timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes, extra_env=None,
    )
    payload = _decode_json(stdout, code, detail)
    if not isinstance(payload, list):
        raise ValueError("Analyzer JSON root must be an array")
    return code, payload


def _digest(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def _relative_path(raw: str, root: Path) -> str:
    """Repository-relative POSIX path; never leak the temporary workspace."""
    candidate = Path(raw)
    try:
        resolved = (candidate if candidate.is_absolute() else root / candidate).resolve()
        return resolved.relative_to(root.resolve()).as_posix()
    except (ValueError, OSError):
        if candidate.is_absolute() or ".." in candidate.parts:
            return candidate.name
        return candidate.as_posix()


def _snippet(root: Path, relative: str, start: int | None, end: int | None) -> str:
    """Matched source lines (whitespace-normalised) used for stable fingerprints."""
    if start is None:
        return ""
    try:
        lines = (root / relative).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    chunk = lines[start - 1 : (end or start)]
    return "\n".join(line.strip() for line in chunk)


def parse_semgrep_payload(
    payload: dict[str, Any],
    *,
    root: Path,
    commit_sha: str,
    scanner_version: str,
    exit_code: int = 0,
) -> EngineResult:
    raw_results = payload.get("results")
    raw_errors = payload.get("errors", [])
    if not isinstance(raw_results, list) or not isinstance(raw_errors, list):
        return EngineResult("semgrep", scanner_version, "error", (),
                            "Invalid Semgrep report: results/errors must be arrays")

    findings: dict[str, Finding] = {}
    malformed = 0
    for item in raw_results:
        if not isinstance(item, dict):
            malformed += 1
            continue
        raw_path = item.get("path")
        raw_check_id = item.get("check_id")
        if not isinstance(raw_path, str) or not raw_path or not isinstance(raw_check_id, str):
            malformed += 1
            continue

        extra = _as_dict(item.get("extra"))
        metadata = _as_dict(extra.get("metadata"))
        severity = SEVERITY_MAP.get(str(extra.get("severity", "UNKNOWN")).upper(),
                                    Severity.UNKNOWN)
        path = _relative_path(raw_path, root)
        start = _as_dict(item.get("start"))
        end = _as_dict(item.get("end"))
        raw_line = start.get("line")
        raw_end_line = end.get("line")
        line = raw_line if type(raw_line) is int and raw_line > 0 else None
        end_line = raw_end_line if type(raw_end_line) is int and raw_end_line > 0 else None
        if raw_line is not None and line is None:
            malformed += 1
            continue
        if raw_end_line is not None and end_line is None:
            malformed += 1
            continue
        if line is not None and end_line is not None and end_line < line:
            malformed += 1
            continue

        # Semgrep prefixes rule ids with the config directory ("app.rules.cerbere...").
        check_id = re.sub(r"^.*?(?=\b(?:cerbere|grepurpl)\.)", "", raw_check_id)
        message = extra.get("message")
        if not isinstance(message, str):
            message = "Semgrep finding"
        evidence_hash = _digest(
            json.dumps({**item, "path": path}, sort_keys=True, ensure_ascii=False)
        )
        fingerprint = _digest(
            f"semgrep|{check_id}|{path}|{_snippet(root, path, line, end_line)}"
        )
        raw_cwe = metadata.get("cwe", [])
        cwe_ids = tuple(x for x in raw_cwe if isinstance(x, str)) if isinstance(
            raw_cwe, list
        ) else ()
        findings.setdefault(evidence_hash, Finding(
            finding_id=evidence_hash,
            title=check_id,
            severity=severity,
            status=FindingStatus.DETECTED,
            description=message,
            evidence=Evidence(
                source="semgrep", rule_id=check_id,
                scanner_version=scanner_version, commit_sha=commit_sha,
                evidence_hash=evidence_hash, file_path=path,
                start_line=line, end_line=end_line, fingerprint=fingerprint,
            ),
            cwe_ids=cwe_ids,
        ))

    has_errors = bool(raw_errors)
    if has_errors or malformed or exit_code not in (0, 1):
        details = []
        if has_errors:
            details.append(f"{len(raw_errors)} error(s) reported by scanner")
        if malformed:
            details.append(f"{malformed} malformed result(s)")
        if exit_code not in (0, 1):
            details.append(f"exit code {exit_code}")
        return EngineResult(
            "semgrep", scanner_version, "partial_failure", tuple(findings.values()),
            "Semgrep report may be incomplete: " + ", ".join(details),
        )
    return EngineResult("semgrep", scanner_version, "success", tuple(findings.values()))



def run_semgrep(
    root: Path,
    *,
    commit_sha: str,
    config_path: Path,
    timeout_seconds: int = 120,
    scanner_version: str | None = None,
) -> EngineResult:
    """Run Semgrep against local rules only; no remote rule downloads."""
    if not root.is_dir() or not config_path.is_file():
        raise ValueError("Workspace and local Semgrep config must exist")
    binary = os.environ.get("GREPURPL_SAST_BINARY", "semgrep")
    opengrep = Path(binary).name.startswith("opengrep")
    flags = ["--taint-intrafile"] if opengrep else ["--metrics=off"]
    version = scanner_version or _tool_version(
        [binary, "--version", "--disable-version-check", *([] if opengrep else flags)]
    )
    if opengrep:
        version = f"opengrep-{version}"
    command = [
        binary, "scan", "--json", "--config", str(config_path),
        *flags, "--disable-version-check", "--no-git-ignore",
        "--quiet", str(root),
    ]
    try:
        code, payload = _run_json_command(command, cwd=root, timeout_seconds=timeout_seconds)
    except FileNotFoundError:
        return EngineResult("semgrep", version, "unavailable", (), "Semgrep not installed")
    except subprocess.TimeoutExpired:
        return EngineResult("semgrep", version, "timeout", (), "Semgrep timed out")
    except ValueError as exc:
        return EngineResult("semgrep", version, "error", (), str(exc))
    return parse_semgrep_payload(
        payload, root=root, commit_sha=commit_sha, scanner_version=version, exit_code=code
    )


def parse_trivy_payload(
    payload: dict[str, Any],
    *,
    commit_sha: str,
    scanner_version: str,
    exit_code: int = 0,
) -> EngineResult:
    raw_targets = payload.get("Results")
    if raw_targets is None and exit_code == 0:
        # Trivy may omit Results when no supported target or vulnerability exists.
        raw_targets = []
    if not isinstance(raw_targets, list):
        return EngineResult(
            "trivy", scanner_version, "error", (), "Invalid or missing Results array"
        )

    findings: dict[str, Finding] = {}
    malformed = 0
    for target in raw_targets:
        if not isinstance(target, dict):
            malformed += 1
            continue
        target_name = target.get("Target")
        if not isinstance(target_name, str) or not target_name:
            malformed += 1
            continue
        raw_vulnerabilities = target.get("Vulnerabilities")
        if raw_vulnerabilities is None:
            continue
        if not isinstance(raw_vulnerabilities, list):
            malformed += 1
            continue
        for item in raw_vulnerabilities:
            if not isinstance(item, dict):
                malformed += 1
                continue
            vuln_id = item.get("VulnerabilityID")
            package = item.get("PkgName")
            if not isinstance(vuln_id, str) or not vuln_id or not isinstance(package, str):
                malformed += 1
                continue
            severity = Severity.__members__.get(
                str(item.get("Severity", "UNKNOWN")).upper(), Severity.UNKNOWN
            )
            evidence_hash = _digest(
                json.dumps({"target": target_name, **item}, sort_keys=True)
            )
            fingerprint = _digest(f"trivy|{vuln_id}|{target_name}|{package}")
            raw_cwe = item.get("CweIDs", [])
            cwe_ids = tuple(x for x in raw_cwe if isinstance(x, str)) if isinstance(
                raw_cwe, list
            ) else ()
            installed = item.get("InstalledVersion")
            raw_fixed = item.get("FixedVersion")
            fixed_versions = tuple(
                part.strip() for part in raw_fixed.split(",") if part.strip()
            ) if isinstance(raw_fixed, str) else ()
            findings.setdefault(evidence_hash, Finding(
                finding_id=evidence_hash,
                title=vuln_id,
                severity=severity,
                status=FindingStatus.DETECTED,
                description=str(item.get("Title") or item.get("Description") or ""),
                evidence=Evidence(
                    source="trivy", rule_id=vuln_id, scanner_version=scanner_version,
                    commit_sha=commit_sha, evidence_hash=evidence_hash,
                    file_path=target_name, fingerprint=fingerprint,
                ),
                cwe_ids=cwe_ids,
                package=package,
                installed_version=installed if isinstance(installed, str) else None,
                fixed_versions=fixed_versions,
            ))

    if exit_code != 0 or malformed:
        reasons = []
        if exit_code != 0:
            reasons.append(f"exit code {exit_code}")
        if malformed:
            reasons.append(f"{malformed} malformed target/finding record(s)")
        return EngineResult(
            "trivy", scanner_version, "partial_failure", tuple(findings.values()),
            "Trivy report may be incomplete: " + ", ".join(reasons),
        )
    return EngineResult("trivy", scanner_version, "success", tuple(findings.values()))



def _trivy_database_provenance(cache_dir: Path) -> tuple[str | None, str | None, str | None]:
    """Return the exact offline database version and timestamps for report provenance."""
    try:
        metadata = json.loads((cache_dir / "db" / "metadata.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None, None, None
    if not isinstance(metadata, dict):
        return None, None, None
    version = metadata.get("Version")
    updated = metadata.get("UpdatedAt")
    next_update = metadata.get("NextUpdate")
    return (
        str(version) if version is not None else None,
        updated if isinstance(updated, str) else None,
        next_update if isinstance(next_update, str) else None,
    )


def _trivy_database_error(
    cache_dir: Path | None, *, now: datetime | None = None, max_age_hours: int = 72
) -> str | None:
    """Return a fail-closed reason when the offline Trivy DB is absent or stale."""
    if cache_dir is None:
        return "Trivy cache directory is not configured"
    metadata_path = cache_dir / "db" / "metadata.json"
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return "Trivy vulnerability database metadata is missing or invalid; refresh the cache"
    if not isinstance(metadata, dict):
        return "Trivy vulnerability database metadata is invalid; refresh the cache"
    if type(metadata.get("Version")) not in (int, str) or not str(metadata.get("Version")).strip():
        return "Trivy vulnerability database version is missing; refresh the cache"

    def timestamp(key: str) -> datetime | None:
        value = metadata.get(key)
        if not isinstance(value, str):
            return None
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)

    next_update = timestamp("NextUpdate")
    downloaded = timestamp("DownloadedAt") or timestamp("UpdatedAt")
    current = now or datetime.now(UTC)
    if next_update is None or downloaded is None:
        return "Trivy vulnerability database timestamps are missing; refresh the cache"
    if downloaded > current + timedelta(minutes=5):
        return "Trivy vulnerability database timestamp is in the future; refresh the cache"
    if current >= next_update:
        return "Trivy vulnerability database has passed NextUpdate; refresh the cache"
    if current - downloaded > timedelta(hours=max_age_hours):
        return (
            f"Trivy vulnerability database is older than {max_age_hours} hours; "
            "refresh the cache"
        )
    return None


def run_trivy_filesystem(
    root: Path,
    *,
    commit_sha: str,
    timeout_seconds: int = 180,
    scanner_version: str | None = None,
    cache_dir: Path | None = None,
) -> EngineResult:
    """Run Trivy filesystem vulnerability scan; package code is not executed.

    The offline vulnerability database must be provisioned out of band in
    ``cache_dir`` (or the directory named by ``CERBERE_TRIVY_CACHE_DIR``).
    """
    if not root.is_dir():
        raise ValueError("Workspace must exist")
    version = scanner_version or _tool_version(["trivy", "--version"])
    cache = cache_dir or (Path(os.environ[TRIVY_CACHE_ENV]) if TRIVY_CACHE_ENV in os.environ
                          else None)
    try:
        max_db_age_hours = int(os.environ.get("GREPURPL_TRIVY_MAX_DB_AGE_HOURS", "72"))
        if max_db_age_hours < 1:
            raise ValueError
    except ValueError:
        return EngineResult(
            "trivy", version, "error", (),
            "GREPURPL_TRIVY_MAX_DB_AGE_HOURS must be a positive integer",
        )
    freshness_error = _trivy_database_error(cache, max_age_hours=max_db_age_hours)
    if freshness_error:
        return EngineResult("trivy", version, "error", (), freshness_error)
    assert cache is not None
    db_version, db_updated_at, db_next_update = _trivy_database_provenance(cache)
    command = [
        "trivy", "fs", "--format", "json", "--scanners", "vuln",
        "--skip-dirs", ".git,node_modules,.venv,venv",
        "--offline-scan", "--skip-db-update", "--quiet",
    ]
    if cache is not None:
        command += ["--cache-dir", str(cache)]
    command.append(str(root))
    try:
        code, payload = _run_json_command(command, cwd=root, timeout_seconds=timeout_seconds)
    except FileNotFoundError:
        return EngineResult("trivy", version, "unavailable", (), "Trivy not installed")
    except subprocess.TimeoutExpired:
        return EngineResult("trivy", version, "timeout", (), "Trivy timed out")
    except ValueError as exc:
        return EngineResult("trivy", version, "error", (), str(exc))
    result = parse_trivy_payload(
        payload, commit_sha=commit_sha, scanner_version=version, exit_code=code
    )
    return EngineResult(
        result.engine, result.version, result.status, result.findings, result.error,
        result.duration_seconds, db_version, db_updated_at, db_next_update,
    )


# --- Gitleaks -------------------------------------------------------------

GITLEAKS_LEAKS_EXIT = 2  # we ask Gitleaks for exit 2 on leaks so that 1 means "error"


def _masked_line(root: Path, relative: str, item: dict[str, Any]) -> str:
    """Source line with the secret's columns cut out: stable fingerprint, no secret."""
    start, end = item.get("StartLine"), item.get("EndLine")
    if not isinstance(start, int) or start != end:
        return ""
    try:
        lines = (root / relative).read_text(encoding="utf-8", errors="replace").splitlines()
        line = lines[start - 1]
    except (OSError, IndexError):
        return ""
    col_start, col_end = item.get("StartColumn"), item.get("EndColumn")
    if isinstance(col_start, int) and isinstance(col_end, int) and 0 < col_start <= col_end:
        line = line[: col_start - 1] + "<secret>" + line[col_end:]
    return line.strip()


def parse_gitleaks_payload(
    payload: list[Any],
    *,
    root: Path,
    commit_sha: str,
    scanner_version: str,
    exit_code: int = 0,
) -> EngineResult:
    """Normalise Gitleaks output without retaining secret values."""
    findings: dict[str, Finding] = {}
    malformed = 0
    for raw in payload:
        if not isinstance(raw, dict):
            malformed += 1
            continue
        rule_id = raw.get("RuleID")
        raw_path = raw.get("File")
        start = raw.get("StartLine")
        end = raw.get("EndLine")
        if (
            not isinstance(rule_id, str) or not rule_id
            or not isinstance(raw_path, str) or not raw_path
            or type(start) is not int or start < 1
            or type(end) is not int or end < start
        ):
            malformed += 1
            continue
        path = _relative_path(raw_path, root)
        start_col = raw.get("StartColumn")
        end_col = raw.get("EndColumn")
        evidence_hash = _digest(json.dumps({
            "rule": rule_id, "path": path, "start": start, "end": end,
            "col": [start_col, end_col],
        }, sort_keys=True))
        fingerprint = _digest(f"gitleaks|{rule_id}|{path}|{_masked_line(root, path, raw)}")
        description = raw.get("Description")
        if not isinstance(description, str):
            description = ""
        findings.setdefault(evidence_hash, Finding(
            finding_id=evidence_hash,
            title=rule_id,
            severity=Severity.HIGH,
            status=FindingStatus.DETECTED,
            description="Potential hard-coded secret (value redacted). " + description,
            evidence=Evidence(
                source="gitleaks", rule_id=rule_id, scanner_version=scanner_version,
                commit_sha=commit_sha, evidence_hash=evidence_hash, file_path=path,
                start_line=start, end_line=end, fingerprint=fingerprint,
            ),
            cwe_ids=("CWE-798",),
        ))
    if exit_code not in (0, GITLEAKS_LEAKS_EXIT) or malformed:
        reasons = []
        if exit_code not in (0, GITLEAKS_LEAKS_EXIT):
            reasons.append(f"exit code {exit_code}")
        if malformed:
            reasons.append(f"{malformed} malformed finding record(s)")
        return EngineResult(
            "gitleaks", scanner_version, "partial_failure", tuple(findings.values()),
            "Gitleaks report may be incomplete: " + ", ".join(reasons),
        )
    return EngineResult("gitleaks", scanner_version, "success", tuple(findings.values()))



def run_gitleaks(
    root: Path,
    *,
    commit_sha: str,
    timeout_seconds: int = 120,
    scanner_version: str | None = None,
) -> EngineResult:
    """Scan the working tree for hard-coded secrets. Values are redacted at the source."""
    if not root.is_dir():
        raise ValueError("Workspace must exist")
    version = scanner_version or _tool_version(["gitleaks", "version"])
    command = [
        "gitleaks", "dir", str(root), "--no-banner", "--no-color", "--log-level", "error",
        "--redact=100", "--max-target-megabytes", "2",
        "--report-format", "json", "--report-path", "-",
        "--exit-code", str(GITLEAKS_LEAKS_EXIT),
    ]
    try:
        code, payload = _run_json_array_command(
            command, cwd=root, timeout_seconds=timeout_seconds
        )
    except FileNotFoundError:
        return EngineResult("gitleaks", version, "unavailable", (), "Gitleaks not installed")
    except subprocess.TimeoutExpired:
        return EngineResult("gitleaks", version, "timeout", (), "Gitleaks timed out")
    except ValueError as exc:
        return EngineResult("gitleaks", version, "error", (), str(exc))
    return parse_gitleaks_payload(
        payload, root=root, commit_sha=commit_sha, scanner_version=version, exit_code=code
    )


# --- Checkov (IaC policy) --------------------------------------------------

def _checkov_severity(raw: object) -> Severity:
    value = str(raw or "").upper()
    if value in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
        return Severity(value.lower())
    return Severity.UNKNOWN


def parse_checkov_payload(
    payload: Any,
    *,
    root: Path,
    commit_sha: str,
    scanner_version: str,
    exit_code: int = 0,
) -> EngineResult:
    """Normalise Checkov's per-framework JSON output without trusting its paths."""
    groups = payload if isinstance(payload, list) else [payload]
    findings: dict[str, Finding] = {}
    malformed = 0
    for group in groups:
        if not isinstance(group, dict):
            malformed += 1
            continue
        results = _as_dict(group.get("results"))
        failed = results.get("failed_checks", [])
        if not isinstance(failed, list):
            malformed += 1
            continue
        framework = str(group.get("check_type") or "iac")
        for item in failed:
            if not isinstance(item, dict):
                malformed += 1
                continue
            check_id = item.get("check_id")
            raw_path = item.get("file_path") or item.get("repo_file_path")
            if not isinstance(check_id, str) or not check_id or not isinstance(raw_path, str):
                malformed += 1
                continue
            path = _relative_path(raw_path, root)
            line_range = item.get("file_line_range")
            line = (
                line_range[0]
                if isinstance(line_range, list)
                and line_range
                and type(line_range[0]) is int
                and line_range[0] > 0
                else None
            )
            end_line = (
                line_range[1]
                if isinstance(line_range, list)
                and len(line_range) > 1
                and type(line_range[1]) is int
                and line_range[1] >= (line or 1)
                else line
            )
            resource = str(item.get("resource") or "")
            title = str(item.get("check_name") or check_id)
            description = str(item.get("description") or item.get("guideline") or title)
            evidence_hash = _digest(json.dumps({
                "framework": framework, "check_id": check_id, "path": path,
                "resource": resource, "line": line, "description": description,
            }, sort_keys=True))
            fingerprint = _digest(f"checkov|{framework}|{check_id}|{path}|{resource}")
            raw_cwe = item.get("cwe")
            cwe_ids = (raw_cwe,) if isinstance(raw_cwe, str) and raw_cwe.startswith("CWE-") else ()
            findings.setdefault(evidence_hash, Finding(
                finding_id=evidence_hash,
                title=title[:300],
                severity=_checkov_severity(item.get("severity")),
                status=FindingStatus.DETECTED,
                description=description[:2000],
                evidence=Evidence(
                    source="checkov", rule_id=check_id, scanner_version=scanner_version,
                    commit_sha=commit_sha, evidence_hash=evidence_hash,
                    file_path=path, start_line=line, end_line=end_line,
                    fingerprint=fingerprint,
                ),
                cwe_ids=cwe_ids,
            ))
    if malformed or exit_code != 0:
        reasons = []
        if malformed:
            reasons.append(f"{malformed} malformed record(s)")
        if exit_code != 0:
            reasons.append(f"exit code {exit_code}")
        return EngineResult(
            "checkov", scanner_version, "partial_failure", tuple(findings.values()),
            "Checkov report may be incomplete: " + ", ".join(reasons),
        )
    return EngineResult("checkov", scanner_version, "success", tuple(findings.values()))


def run_checkov(
    root: Path,
    *,
    commit_sha: str,
    timeout_seconds: int = 180,
    scanner_version: str | None = None,
) -> EngineResult:
    """Run local Checkov policies against IaC files; no remote checks or code execution."""
    if not root.is_dir():
        raise ValueError("Workspace must exist")
    version = scanner_version or _tool_version(["checkov", "--version"])
    command = [
        "checkov", "-d", str(root), "-o", "json", "--quiet", "--compact",
        "--soft-fail", "--skip-download",
    ]
    try:
        code, payload, stderr = _run_raw(
            command, cwd=root, timeout_seconds=timeout_seconds,
            max_output_bytes=20_000_000, extra_env=None,
        )
        decoded = _decode_json(payload, code, stderr)
    except FileNotFoundError:
        return EngineResult("checkov", version, "unavailable", (), "Checkov not installed")
    except subprocess.TimeoutExpired:
        return EngineResult("checkov", version, "timeout", (), "Checkov timed out")
    except ValueError as exc:
        return EngineResult("checkov", version, "error", (), str(exc))
    return parse_checkov_payload(
        decoded, root=root, commit_sha=commit_sha,
        scanner_version=version, exit_code=code,
    )


# --- OSV-Scanner (offline dependency intelligence) ------------------------

def _osv_database_error(
    cache_dir: Path | None,
    *,
    now: datetime | None = None,
    max_age_hours: int = 72,
) -> str | None:
    """Fail closed when the pre-provisioned OSV offline database is absent or stale."""
    if cache_dir is None or not cache_dir.is_dir():
        return "OSV offline database directory is not configured or missing"
    archives = tuple(cache_dir.rglob("all.zip"))
    if not archives:
        return "OSV offline database is missing; provision it out of band"
    try:
        newest = max(path.stat().st_mtime for path in archives)
    except OSError:
        return "OSV offline database cannot be inspected"
    current = (now or datetime.now(UTC)).timestamp()
    if newest > current + 300:
        return "OSV offline database timestamp is in the future"
    if current - newest > max_age_hours * 3600:
        return f"OSV offline database is older than {max_age_hours} hours; refresh the cache"
    return None


def _osv_severity(item: dict[str, Any]) -> Severity:
    database = _as_dict(item.get("database_specific"))
    declared = str(database.get("severity") or "").upper()
    if declared in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
        return Severity(declared.lower())
    for entry in item.get("severity", []) if isinstance(item.get("severity"), list) else []:
        if not isinstance(entry, dict):
            continue
        score = entry.get("score")
        if isinstance(score, str):
            match = re.search(r"CVSS:[0-9.]+/.*", score)
            if match:
                # CVSS vectors are not numeric; keep severity unknown unless OSV
                # provides a numeric score in a future schema.
                continue
            try:
                numeric = float(score)
            except ValueError:
                continue
            if numeric >= 9:
                return Severity.CRITICAL
            if numeric >= 7:
                return Severity.HIGH
            if numeric >= 4:
                return Severity.MEDIUM
            return Severity.LOW
    return Severity.UNKNOWN


def parse_osv_payload(
    payload: dict[str, Any],
    *,
    root: Path,
    commit_sha: str,
    scanner_version: str,
    exit_code: int = 0,
) -> EngineResult:
    raw_results = payload.get("results")
    if not isinstance(raw_results, list):
        return EngineResult(
            "osv", scanner_version, "error", (),
            "Invalid OSV report: results must be an array",
        )
    findings: dict[str, Finding] = {}
    malformed = 0
    for result in raw_results:
        if not isinstance(result, dict):
            malformed += 1
            continue
        source = _as_dict(result.get("source"))
        raw_path = source.get("path")
        packages = result.get("packages")
        if not isinstance(raw_path, str) or not isinstance(packages, list):
            malformed += 1
            continue
        path = _relative_path(raw_path, root)
        for package_result in packages:
            if not isinstance(package_result, dict):
                malformed += 1
                continue
            package_data = _as_dict(package_result.get("package"))
            name = package_data.get("name")
            version = package_data.get("version")
            vulnerabilities = package_result.get("vulnerabilities", [])
            if not isinstance(name, str) or not isinstance(vulnerabilities, list):
                malformed += 1
                continue
            for vulnerability in vulnerabilities:
                if not isinstance(vulnerability, dict):
                    malformed += 1
                    continue
                vuln_id = vulnerability.get("id")
                if not isinstance(vuln_id, str) or not vuln_id:
                    malformed += 1
                    continue
                aliases = vulnerability.get("aliases", [])
                title = vuln_id
                description = vulnerability.get("summary") or vulnerability.get("details") or ""
                affected = vulnerability.get("affected", [])
                fixed: set[str] = set()
                if isinstance(affected, list):
                    for entry in affected:
                        if not isinstance(entry, dict):
                            continue
                        ranges = entry.get("ranges", [])
                        if not isinstance(ranges, list):
                            continue
                        for range_item in ranges:
                            if not isinstance(range_item, dict):
                                continue
                            events = range_item.get("events", [])
                            if isinstance(events, list):
                                for event in events:
                                    if (
                                        isinstance(event, dict)
                                        and isinstance(event.get("fixed"), str)
                                    ):
                                        fixed.add(event["fixed"])
                evidence_hash = _digest(json.dumps({
                    "id": vuln_id, "path": path, "package": name,
                    "version": version, "aliases": aliases,
                }, sort_keys=True))
                fingerprint = _digest(f"osv|{vuln_id}|{path}|{name}")
                raw_cwes = _as_dict(vulnerability.get("database_specific")).get("cwe_ids", [])
                cwes = (
                    tuple(value for value in raw_cwes if isinstance(value, str))
                    if isinstance(raw_cwes, list)
                    else ()
                )
                findings.setdefault(evidence_hash, Finding(
                    finding_id=evidence_hash,
                    title=title,
                    severity=_osv_severity(vulnerability),
                    status=FindingStatus.DETECTED,
                    description=str(description)[:4000],
                    evidence=Evidence(
                        source="osv", rule_id=vuln_id, scanner_version=scanner_version,
                        commit_sha=commit_sha, evidence_hash=evidence_hash,
                        file_path=path, fingerprint=fingerprint,
                    ),
                    cwe_ids=cwes,
                    package=name,
                    installed_version=version if isinstance(version, str) else None,
                    fixed_versions=tuple(sorted(fixed)),
                ))
    if malformed or exit_code not in (0, 1):
        reasons = []
        if malformed:
            reasons.append(f"{malformed} malformed record(s)")
        if exit_code not in (0, 1):
            reasons.append(f"exit code {exit_code}")
        return EngineResult(
            "osv", scanner_version, "partial_failure", tuple(findings.values()),
            "OSV report may be incomplete: " + ", ".join(reasons),
        )
    return EngineResult("osv", scanner_version, "success", tuple(findings.values()))


def run_osv_scanner(
    root: Path,
    *,
    commit_sha: str,
    timeout_seconds: int = 240,
    scanner_version: str | None = None,
    cache_dir: Path | None = None,
) -> EngineResult:
    """Run OSV-Scanner against a pre-provisioned offline database; never sends manifests."""
    if not root.is_dir():
        raise ValueError("Workspace must exist")
    version = scanner_version or _tool_version(["osv-scanner", "--version"])
    cache = cache_dir or (
        Path(os.environ["GREPURPL_OSV_CACHE_DIR"])
        if os.environ.get("GREPURPL_OSV_CACHE_DIR") else None
    )
    try:
        max_age = int(os.environ.get("GREPURPL_OSV_MAX_DB_AGE_HOURS", "72"))
        if max_age < 1:
            raise ValueError
    except ValueError:
        return EngineResult(
            "osv", version, "error", (),
            "GREPURPL_OSV_MAX_DB_AGE_HOURS must be a positive integer",
        )
    freshness = _osv_database_error(cache, max_age_hours=max_age)
    if freshness:
        return EngineResult("osv", version, "error", (), freshness)
    assert cache is not None
    command = [
        "osv-scanner", "scan", "source", "--recursive", "--offline",
        "--format", "json", "--verbosity", "error", str(root),
    ]
    try:
        code, payload, stderr = _run_raw(
            command, cwd=root, timeout_seconds=timeout_seconds,
            max_output_bytes=20_000_000,
            extra_env={"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(cache)},
        )
        decoded = _decode_json(payload, code, stderr)
    except FileNotFoundError:
        return EngineResult("osv", version, "unavailable", (), "OSV-Scanner not installed")
    except subprocess.TimeoutExpired:
        return EngineResult("osv", version, "timeout", (), "OSV-Scanner timed out")
    except ValueError as exc:
        return EngineResult("osv", version, "error", (), str(exc))
    if not isinstance(decoded, dict):
        return EngineResult("osv", version, "error", (), "OSV report root must be an object")
    return parse_osv_payload(
        decoded, root=root, commit_sha=commit_sha,
        scanner_version=version, exit_code=code,
    )


# --- Zizmor (GitHub Actions workflow security) ----------------------------

def _zizmor_severity(raw: object) -> Severity:
    value = str(raw or "").strip().lower()
    return {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
        "informational": Severity.INFO,
        "info": Severity.INFO,
    }.get(value, Severity.UNKNOWN)


def parse_zizmor_payload(
    payload: Any,
    *,
    root: Path,
    commit_sha: str,
    scanner_version: str,
) -> EngineResult:
    """Normalize Zizmor JSON v1 findings from local workflow/action files."""
    if not isinstance(payload, list):
        return EngineResult(
            "zizmor", scanner_version, "error", (),
            "Invalid Zizmor report: expected a JSON array",
        )
    findings: dict[str, Finding] = {}
    malformed = 0
    for item in payload:
        if not isinstance(item, dict):
            malformed += 1
            continue
        if item.get("ignored") is True:
            continue
        rule_id = item.get("ident")
        if not isinstance(rule_id, str) or not rule_id:
            malformed += 1
            continue
        determinations = _as_dict(item.get("determinations"))
        locations = item.get("locations", [])
        valid_locations = (
            [value for value in locations if isinstance(value, dict)]
            if isinstance(locations, list)
            else []
        )
        location = next(
            (
                value for value in valid_locations
                if _as_dict(value.get("symbolic")).get("kind") == "Primary"
            ),
            valid_locations[0] if valid_locations else {},
        )
        symbolic = _as_dict(location.get("symbolic")) if isinstance(location, dict) else {}
        key = _as_dict(symbolic.get("key"))
        local = _as_dict(key.get("Local"))
        raw_path = local.get("verbatim_path")
        path = _relative_path(raw_path, root) if isinstance(raw_path, str) else None
        concrete = _as_dict(location.get("concrete")) if isinstance(location, dict) else {}
        concrete_location = _as_dict(concrete.get("location"))
        start_point = _as_dict(concrete_location.get("start_point"))
        raw_row = start_point.get("row")
        line = raw_row + 1 if type(raw_row) is int and raw_row >= 0 else None
        description = str(item.get("desc") or rule_id)[:3000]
        title = rule_id.replace("-", " ").replace("_", " ").title()
        evidence_hash = _digest(json.dumps({
            "rule": rule_id, "path": path, "line": line, "description": description,
        }, sort_keys=True))
        fingerprint = _digest(
            f"zizmor|{rule_id}|{path or ''}|{_snippet(root, path or '', line, line)}"
        )
        findings.setdefault(evidence_hash, Finding(
            finding_id=evidence_hash,
            title=title,
            severity=_zizmor_severity(determinations.get("severity")),
            status=FindingStatus.DETECTED,
            description=description,
            evidence=Evidence(
                source="zizmor", rule_id=rule_id, scanner_version=scanner_version,
                commit_sha=commit_sha, evidence_hash=evidence_hash,
                file_path=path, start_line=line, end_line=line,
                fingerprint=fingerprint,
            ),
        ))
    if malformed:
        return EngineResult(
            "zizmor", scanner_version, "partial_failure", tuple(findings.values()),
            f"Zizmor report may be incomplete: {malformed} malformed finding(s)",
        )
    return EngineResult("zizmor", scanner_version, "success", tuple(findings.values()))


def run_zizmor(
    root: Path,
    *,
    commit_sha: str,
    timeout_seconds: int = 120,
    scanner_version: str | None = None,
) -> EngineResult:
    """Audit local GitHub Actions workflows/actions; never fetch the target repository."""
    if not root.is_dir():
        raise ValueError("Workspace must exist")
    version = scanner_version or _tool_version(["zizmor", "--version"])
    github_dir = root / ".github"
    inputs: list[Path] = []
    workflows = github_dir / "workflows"
    if (root / "action.yml").is_file() and not (root / "action.yml").is_symlink():
        inputs.append(root / "action.yml")
    if (root / "action.yaml").is_file() and not (root / "action.yaml").is_symlink():
        inputs.append(root / "action.yaml")
    if workflows.is_dir():
        inputs.extend(
            path for path in sorted(workflows.iterdir())
            if path.is_file() and not path.is_symlink() and path.suffix.lower() in {".yml", ".yaml"}
        )
    actions = github_dir / "actions"
    if actions.is_dir():
        inputs.extend(
            path for path in sorted(actions.rglob("action.yml"))
            if path.is_file() and not path.is_symlink()
        )
        inputs.extend(
            path for path in sorted(actions.rglob("action.yaml"))
            if path.is_file() and not path.is_symlink()
        )
    if not inputs:
        return EngineResult("zizmor", version, "success", ())
    if len(inputs) > 500:
        return EngineResult(
            "zizmor", version, "partial_failure", (),
            "More than 500 GitHub Actions files were found; Zizmor input limit reached.",
        )
    online_requested = os.environ.get("GREPURPL_ZIZMOR_ONLINE") == "1"
    token = os.environ.get("GITHUB_TOKEN") if online_requested else None
    if online_requested and not token:
        return EngineResult(
            "zizmor", version, "partial_failure", (),
            "Online Zizmor audits were requested but no read-only GITHUB_TOKEN is configured.",
        )
    command = [
        "zizmor", *([] if online_requested else ["--offline"]),
        "--no-config", "--no-exit-codes", "--strict-collection", "--format=json-v1",
        "--collect=workflows,actions", *[str(path) for path in inputs],
    ]
    try:
        child_env = {"GITHUB_TOKEN": token} if token else {"ZIZMOR_OFFLINE": "1"}
        code, stdout, detail = _run_raw(
            command, cwd=root, timeout_seconds=timeout_seconds,
            max_output_bytes=20_000_000, extra_env=child_env,
        )
        payload = _decode_json(stdout, code, detail)
    except FileNotFoundError:
        return EngineResult("zizmor", version, "unavailable", (), "Zizmor not installed")
    except subprocess.TimeoutExpired:
        return EngineResult("zizmor", version, "timeout", (), "Zizmor timed out")
    except ValueError as exc:
        return EngineResult("zizmor", version, "error", (), str(exc))
    result = parse_zizmor_payload(
        payload, root=root, commit_sha=commit_sha, scanner_version=version,
    )
    if code != 0 and result.status == "success":
        return EngineResult(
            "zizmor", version, "partial_failure", result.findings,
            f"Zizmor exited with code {code}; output may be incomplete.",
        )
    if not online_requested and result.status == "success":
        return EngineResult(
            "zizmor", version, "partial_failure", result.findings,
            "Offline mode omits GitHub API-dependent audits (for example known-vulnerable "
            "action references and commit provenance). Configure GREPURPL_ZIZMOR_ONLINE=1 "
            "with a read-only GITHUB_TOKEN to enable them.",
        )
    return result
