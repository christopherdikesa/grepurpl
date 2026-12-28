"""Deterministic configuration hardening checks for repository security audits.

These checks inspect configuration as data. They never execute repository code,
contact deployment targets, or claim that a heuristic signal is exploitable.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from cerbere_flow.engines import EngineResult
from cerbere_flow.models import Evidence, Finding, FindingStatus, Severity

IGNORED_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "vendor",
    "dist", "build", "__pycache__", ".mypy_cache", ".pytest_cache",
}
MAX_FILES = 8_000
MAX_FILE_BYTES = 1_000_000

# rule_id, severity, description, regex
RULES: tuple[tuple[str, Severity, str, re.Pattern[str]], ...] = (
    ("workflow.write-all", Severity.HIGH,
     "GitHub Actions grants write-all permissions. Prefer least-privilege job-level permissions.",
     re.compile(r"(?im)^\s*permissions\s*:\s*write-all\s*(?:#.*)?$")),
    ("workflow.pull-request-target-checkout", Severity.CRITICAL,
     "pull_request_target combined with checkout of an untrusted pull-request ref can expose repository secrets.",
     re.compile(r"(?is)pull_request_target\s*:.*?actions/checkout@[^\n]*\n(?:[^\n]*\n){0,8}[^\n]*(?:ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.(?:head\.)?sha)")),
    ("workflow.unpinned-action", Severity.MEDIUM,
     "GitHub Action is referenced by a mutable tag or branch rather than an immutable commit SHA.",
     re.compile(r"(?im)^\s*uses\s*:\s*[\w.-]+/[\w.-]+@(?:v?\d+(?:\.\d+){0,2}|main|master)\s*(?:#.*)?$")),
    ("docker.latest-tag", Severity.MEDIUM,
     "Container image uses the mutable latest tag. Pin a reviewed version or digest.",
     re.compile(r"(?im)^\s*FROM\s+[^\s]+:latest\b")),
    ("docker.no-user", Severity.MEDIUM,
     "Dockerfile does not declare a non-root USER. Verify the runtime user explicitly.",
     re.compile(r"(?im)^\s*FROM\s+")),
    ("docker.remote-add", Severity.MEDIUM,
     "Docker ADD references a remote URL. Prefer a verified download step with checksum validation.",
     re.compile(r"(?im)^\s*ADD\s+https?://")),
    ("docker.curl-pipe-shell", Severity.HIGH,
     "Docker build pipes a remote download directly into a shell.",
     re.compile(r"(?im)^.*\bcurl\b[^\n|]*\|\s*(?:ba)?sh\b")),
    ("iac.public-ingress", Severity.HIGH,
     "Infrastructure configuration appears to allow ingress from all IPv4 addresses. Confirm intended exposure.",
     re.compile(r'(?im)(?:0\.0\.0\.0/0|cidr_blocks\s*=\s*\[[^\]]*0\.0\.0\.0/0)')),
    ("k8s.privileged-container", Severity.CRITICAL,
     "Kubernetes workload enables privileged container execution.",
     re.compile(r"(?im)^\s*privileged\s*:\s*true\s*(?:#.*)?$")),
    ("k8s.allow-privilege-escalation", Severity.HIGH,
     "Kubernetes container allows privilege escalation.",
     re.compile(r"(?im)^\s*allowPrivilegeEscalation\s*:\s*true\s*(?:#.*)?$")),
    ("k8s.host-network", Severity.HIGH,
     "Kubernetes workload shares the host network namespace.",
     re.compile(r"(?im)^\s*hostNetwork\s*:\s*true\s*(?:#.*)?$")),
    ("compose.privileged", Severity.CRITICAL,
     "Docker Compose service runs in privileged mode.",
     re.compile(r"(?im)^\s*privileged\s*:\s*true\s*(?:#.*)?$")),
    ("compose.docker-socket", Severity.CRITICAL,
     "Docker Compose mounts the Docker socket, which can grant host-level control.",
     re.compile(r"(?im)^\s*-\s*['\"]?/var/run/docker\.sock:/var/run/docker\.sock")),
    ("web.cors-wildcard", Severity.HIGH,
     "CORS configuration appears to allow every origin. Confirm credentials and sensitive endpoints are not exposed.",
     re.compile(r'''(?i)(?:allow_origins|Access-Control-Allow-Origin|cors)\s*[:=]\s*['"]\*['"]''')),
    ("web.debug-enabled", Severity.MEDIUM,
     "Debug mode appears enabled in a configuration file. Do not enable debug in production.",
     re.compile(r"(?im)^\s*(?:debug|debug_mode)\s*[:=]\s*(?:true|1)\s*(?:#.*)?$")),
)

SUFFIXES = {".yml", ".yaml", ".tf", ".hcl", ".toml", ".ini", ".conf", ".json", ".env", ".properties"}
SPECIAL_NAMES = {"Dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}


def run_hardening_checks(root: Path, *, commit_sha: str) -> EngineResult:
    """Inspect common CI, container, IaC and web configuration patterns."""
    if not root.is_dir():
        raise ValueError("Workspace must exist")
    findings: dict[str, Finding] = {}
    scanned = 0
    skipped = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        relative = path.relative_to(root)
        if any(part in IGNORED_DIRS for part in relative.parts):
            continue
        if path.name not in SPECIAL_NAMES and path.suffix.lower() not in SUFFIXES:
            continue
        if scanned >= MAX_FILES:
            skipped += 1
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                skipped += 1
                continue
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            skipped += 1
            continue
        scanned += 1
        for rule_id, severity, description, pattern in RULES:
            # Avoid applying Docker-specific rules to arbitrary YAML/TOML files.
            if rule_id.startswith("docker.") and path.name != "Dockerfile":
                continue
            if rule_id.startswith("compose.") and path.name not in {
                "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"
            }:
                continue
            if rule_id.startswith("workflow.") and ".github/workflows" not in relative.as_posix():
                continue
            if rule_id.startswith("k8s.") and not (
                path.suffix.lower() in {".yml", ".yaml"} and
                ("k8s" in relative.parts or "kubernetes" in relative.parts or "manifests" in relative.parts)
            ):
                continue
            if rule_id.startswith("iac.") and path.suffix.lower() not in {".tf", ".hcl", ".yml", ".yaml"}:
                continue
            for match in pattern.finditer(content):
                line = content.count("\n", 0, match.start()) + 1
                evidence_text = f"{rule_id}|{relative.as_posix()}|{line}|{match.group(0).strip()}"
                digest = hashlib.sha256(evidence_text.encode()).hexdigest()
                findings.setdefault(digest, Finding(
                    finding_id="sha256:" + digest,
                    title=rule_id,
                    severity=severity,
                    status=FindingStatus.DETECTED,
                    description=description,
                    evidence=Evidence(
                        source="grepurpl-hardening",
                        rule_id=rule_id,
                        scanner_version="builtin-1",
                        commit_sha=commit_sha,
                        evidence_hash="sha256:" + digest,
                        file_path=relative.as_posix(),
                        start_line=line,
                        end_line=line,
                        fingerprint="sha256:" + digest,
                    ),
                    cwe_ids=(),
                ))
    if skipped:
        return EngineResult(
            "hardening", "builtin-1", "partial_failure", tuple(findings.values()),
            f"Configuration inspection was incomplete: {skipped} file(s) skipped by safety limits.",
        )
    return EngineResult("hardening", "builtin-1", "success", tuple(findings.values()))
