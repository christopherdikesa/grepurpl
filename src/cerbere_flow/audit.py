"""Orchestration for static-only assessments of a repository, archive or folder."""
# ruff: noqa: I001

from __future__ import annotations

import hashlib
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

from cerbere_flow.domain import normalize_domain_url, run_zap_baseline, scan_domain
from cerbere_flow.engines import (
    EngineResult,
    run_checkov,
    run_gitleaks,
    run_osv_scanner,
    run_semgrep,
    run_trivy_filesystem,
    run_zizmor,
)
from cerbere_flow.extra_engines import run_ai_review, run_guarddog
from cerbere_flow.github import RetrievedRepository, fetch_public_repository
from cerbere_flow.hardening import run_hardening_checks
from cerbere_flow.inventory import Inventory, build_inventory
from cerbere_flow.models import CheckCoverage, Finding
from cerbere_flow.repository import parse_public_github_url
from cerbere_flow.scoring import ScoreResult, calculate_observed_score
from cerbere_flow.sources import extract_zip_archive, snapshot_directory

REPORT_SCHEMA_VERSION = 6
ALL_ENGINES = ("semgrep", "trivy", "osv", "gitleaks", "hardening", "checkov", "zizmor")
# Run only when explicitly selected (network access; ai_review sends code to Anthropic).
OPTIONAL_ENGINES = ("guarddog", "ai_review")
KNOWN_ENGINES = ALL_ENGINES + OPTIONAL_ENGINES


@dataclass(frozen=True, slots=True)
class AuditReport:
    source_kind: str  # "github" | "zip" | "directory" | "domain" | "github_domain"
    repository: str
    commit_sha: str  # commit SHA for GitHub, "sha256:<digest>" for zip/directory
    rules_digest: str
    inventory: Inventory
    retrieval: RetrievedRepository
    engines: tuple[EngineResult, ...]
    coverage: CheckCoverage
    score: ScoreResult
    limitations: tuple[str, ...]
    language_check_coverage: dict[str, dict[str, Any]] = field(default_factory=dict)
    non_scored_findings: tuple[Finding, ...] = ()

    @property
    def findings(self) -> tuple[Finding, ...]:
        """Flatten scanner results into the canonical, evidence-backed finding set."""
        return tuple(finding for engine in self.engines for finding in engine.findings)




_LOCKS = {
    "pyproject.toml": ("poetry.lock", "uv.lock", "pdm.lock"),
    "package.json": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"),
}


def _unlocked_manifests(workspace: Path, manifests: tuple[str, ...]) -> list[str]:
    """Find Python/Node manifests without a same-workspace or ancestor lockfile."""
    unlocked: list[str] = []
    for manifest in manifests:
        path = workspace / manifest
        expected = _LOCKS.get(path.name)
        if not expected:
            continue
        parent = path.parent
        found = False
        while True:
            if any((parent / lockfile).is_file() for lockfile in expected):
                found = True
                break
            if parent == workspace:
                break
            parent = parent.parent
        if not found:
            unlocked.append(manifest)
    return sorted(unlocked)


def _html_with_inline_scripts(workspace: Path) -> list[str]:
    """List bounded HTML files containing script elements; these are not scanned."""
    import re

    ignored = {".git", ".hg", ".svn", ".venv", "venv", "node_modules", "vendor",
               "dist", "build", "__pycache__", ".mypy_cache", ".pytest_cache"}
    script = re.compile(r"<script\b(?![^>]*\bsrc\s*=)[^>]*>", re.IGNORECASE)
    matches: list[str] = []
    for path in sorted(workspace.rglob("*")):
        if (not path.is_file() or path.is_symlink()
                or any(part in ignored for part in path.relative_to(workspace).parts)
                or path.suffix.lower() not in {".html", ".htm"}):
            continue
        try:
            if path.stat().st_size > 2_000_000:
                continue
            if script.search(path.read_text(encoding="utf-8", errors="replace")):
                matches.append(path.relative_to(workspace).as_posix())
        except OSError:
            continue
    return matches


def _is_test_or_demo_path(file_path: str | None) -> bool:
    if not file_path:
        return False
    from pathlib import PurePosixPath

    parts = {part.lower() for part in PurePosixPath(file_path).parts}
    name = PurePosixPath(file_path).name.lower()
    non_production_dirs = {
        "test", "tests", "__tests__", "demo", "demos", "examples",
        "benchmarks", "benchmark", "harness",
    }
    return bool(
        parts & non_production_dirs
        or name.startswith(("test_", "test.", "demo_", "benchmark_"))
        or name.endswith(("_test.py", ".spec.js", ".spec.ts", ".test.js", ".test.ts"))
    )


def _validated_rules(rules_path: Path) -> tuple[Path, str]:
    resolved = rules_path.resolve()
    if not resolved.is_file():
        raise ValueError(f"Semgrep rules file does not exist: {resolved}")
    return resolved, "sha256:" + hashlib.sha256(resolved.read_bytes()).hexdigest()


def _rule_languages(rules_path: Path) -> dict[str, list[str]]:
    """Return configured Semgrep rule IDs grouped by language from the local pack."""
    try:
        config = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ValueError("Could not parse the Semgrep rule pack") from exc
    raw_rules = config.get("rules") if isinstance(config, dict) else None
    if not isinstance(raw_rules, list):
        raise ValueError("Semgrep rule pack must contain a rules list")
    rules_by_language: dict[str, list[str]] = {}
    for rule in raw_rules:
        if not isinstance(rule, dict):
            raise ValueError("Semgrep rule pack contains an invalid rule")
        rule_id = rule.get("id")
        languages = rule.get("languages")
        if not isinstance(rule_id, str) or not rule_id:
            raise ValueError("Semgrep rule pack contains a rule without an id")
        if not isinstance(languages, list) or not languages:
            raise ValueError(f"Semgrep rule '{rule_id}' has no languages")
        for language in languages:
            if isinstance(language, str):
                rules_by_language.setdefault(language.lower(), []).append(rule_id)
    return rules_by_language


def _assess(
    *,
    source_kind: str,
    workspace: Path,
    retrieved: RetrievedRepository,
    rules_path: Path,
    rules_digest: str,
    selected_engines: tuple[str, ...] = ALL_ENGINES,
) -> AuditReport:
    unknown = set(selected_engines) - set(KNOWN_ENGINES)
    if unknown or not selected_engines:
        raise ValueError(f"Engines must be a non-empty subset of {KNOWN_ENGINES}")
    inventory = build_inventory(workspace)
    rule_catalog = _rule_languages(rules_path)
    rule_counts = {language: len(rule_ids) for language, rule_ids in rule_catalog.items()}
    results: list[EngineResult] = []
    if "semgrep" in selected_engines:
        results.append(
            run_semgrep(workspace, commit_sha=retrieved.commit_sha, config_path=rules_path)
        )
    if "trivy" in selected_engines:
        results.append(run_trivy_filesystem(workspace, commit_sha=retrieved.commit_sha))
    if "gitleaks" in selected_engines:
        results.append(run_gitleaks(workspace, commit_sha=retrieved.commit_sha))
    if "hardening" in selected_engines:
        results.append(run_hardening_checks(workspace, commit_sha=retrieved.commit_sha))
    if "checkov" in selected_engines:
        results.append(run_checkov(workspace, commit_sha=retrieved.commit_sha))
    if "osv" in selected_engines:
        results.append(run_osv_scanner(workspace, commit_sha=retrieved.commit_sha))
    if "zizmor" in selected_engines:
        results.append(run_zizmor(workspace, commit_sha=retrieved.commit_sha))
    if "guarddog" in selected_engines:
        results.append(run_guarddog(workspace, commit_sha=retrieved.commit_sha))
    if "ai_review" in selected_engines:
        results.append(run_ai_review(workspace, commit_sha=retrieved.commit_sha))
    engines = tuple(results)
    deselected = [name for name in ALL_ENGINES if name not in selected_engines]
    findings = tuple(item for engine in engines for item in engine.findings)
    non_scored_findings = tuple(
        item for item in findings
        if _is_test_or_demo_path(item.evidence.file_path)
        or item.evidence.source == "ai_review"
    )
    scored_findings = tuple(item for item in findings if item not in non_scored_findings)

    language_check_coverage: dict[str, dict[str, Any]] = {}
    semgrep = next((engine for engine in engines if engine.engine == "semgrep"), None)
    unlocked_manifests = _unlocked_manifests(workspace, inventory.manifests)
    inline_script_files = _html_with_inline_scripts(workspace)
    source_complete = not bool(
        retrieved.skipped_files or inventory.truncated or inventory.parse_errors
        or unlocked_manifests or inline_script_files
    )
    for language in inventory.languages:
        applicable = rule_counts.get(language, 0)
        executed = applicable if semgrep is not None and semgrep.status == "success" else 0
        language_check_coverage[language] = {
            "applicable_checks": applicable,
            "executed_checks": executed,
            "status": (
                "unsupported" if applicable == 0 else
                "configured_rules_executed" if executed == applicable and source_complete else
                "configured_rules_partial" if executed else
                "not_executed"
            ),
            "coverage_scope": "configured_semgrep_rule_pack_only",
            "rule_count": applicable,
            "source_complete": source_complete,
            "checks": [
                {
                    "rule_id": rule_id,
                    "status": (
                        "executed" if source_complete else "executed_partial_scope"
                    ) if semgrep is not None and semgrep.status == "success" else "not_executed",
                }
                for rule_id in rule_catalog.get(language, [])
            ],
        }
    unsupported_languages = {
        language for language in inventory.languages
        if language not in {"json", "yaml"} and rule_counts.get(language, 0) == 0
    }
    incomplete_source = bool(
        retrieved.skipped_files
        or inventory.truncated
        or inventory.parse_errors
        or inventory.unsupported_files
        or unsupported_languages
        or not inventory.languages
        or unlocked_manifests
        or inline_script_files
    )
    # One check per known engine plus source-scope completeness. An engine the
    # caller deselected still counts as applicable-but-skipped: the numeric score
    # stays withheld rather than implying full coverage.
    applicable_checks = len(ALL_ENGINES) + len(set(selected_engines) & set(OPTIONAL_ENGINES)) + 1
    executed_checks = sum(engine.status == "success" for engine in engines)
    failed_checks = sum(engine.status in ("error", "partial_failure") for engine in engines)
    skipped_checks = sum(engine.status in ("unavailable", "timeout") for engine in engines)
    skipped_checks += len(deselected)
    if incomplete_source:
        skipped_checks += 1
    else:
        executed_checks += 1
    coverage = CheckCoverage(
        applicable_checks=applicable_checks,
        executed_checks=executed_checks,
        failed_checks=failed_checks,
        skipped_checks=skipped_checks,
    )
    score = calculate_observed_score(scored_findings, coverage)
    limitations = [
        "Static analysis only; source code and build scripts were not executed.",
        "Dynamic exploitability validation was not performed.",
        "Python taint flows are static investigation signals; they are not confirmed "
        "vulnerabilities and are not included in the observed-risk score.",
        "Secret scanning covers the current files only (no git history) and the built-in "
        "Gitleaks rules; secret values are redacted and never stored.",
        "The result covers configured local Semgrep rules, Trivy and offline OSV dependency "
        "checks, Gitleaks secret rules, Checkov IaC policies and GrePurpl configuration "
        "hardening heuristics and Zizmor workflow checks. Hardening/Zizmor findings are "
        "signals, not proof of exploitability.",
        "Semgrep language coverage is rule-count based; it does not measure "
        "rule quality, precision or recall.",
        "A clean result is not proof that the code is secure.",
    ]
    for name in deselected:
        limitations.append(f"Engine '{name}' was not selected and did not run.")
    for engine in engines:
        if engine.status != "success":
            limitations.append(
                f"Engine '{engine.engine}' status is '{engine.status}'"
                + (f": {engine.error}" if engine.error else "")
                + "; its findings may be missing or incomplete."
            )
    if unlocked_manifests:
        limitations.append(
            "Dependency manifests without a matching lockfile: " + ", ".join(unlocked_manifests)
        )
    if inline_script_files:
        limitations.append(
            "HTML files contain inline JavaScript that is not analyzed: "
            + ", ".join(inline_script_files)
        )
    if non_scored_findings:
        limitations.append(
            f"{len(non_scored_findings)} finding(s) from tests, demos or AI review "
            "are shown separately "
            "and excluded from the observed-risk score."
        )
    if retrieved.skipped_files:
        limitations.append("Some files were skipped due to safety limits.")
    if inventory.truncated:
        limitations.append("Source inventory reached a configured size or file-count limit.")
    if unsupported_languages:
        limitations.append(
            "Languages outside the current Semgrep rule scope were found: "
            + ", ".join(sorted(unsupported_languages))
        )
    if not inventory.languages:
        limitations.append("No supported programming language was identified.")
    if inventory.parse_errors:
        limitations.append(
            f"Repository intelligence could not parse {len(inventory.parse_errors)} file(s)."
        )
    if inventory.unsupported_files:
        limitations.append(
            f"Repository intelligence identified {len(inventory.unsupported_files)} "
            "file(s) in unsupported languages."
        )
    return AuditReport(
        source_kind=source_kind,
        repository=retrieved.repository,
        commit_sha=retrieved.commit_sha,
        rules_digest=rules_digest,
        inventory=inventory,
        retrieval=retrieved,
        engines=engines,
        coverage=coverage,
        score=score,
        limitations=tuple(limitations),
        language_check_coverage=language_check_coverage,
        non_scored_findings=non_scored_findings,
    )


def audit_domain(url: str) -> AuditReport:
    """Assess one explicitly supplied public web origin using passive checks only."""
    origin, host = normalize_domain_url(url)
    commit_sha = "sha256:" + hashlib.sha256(origin.encode()).hexdigest()
    results = (
        scan_domain(origin, commit_sha=commit_sha),
        run_zap_baseline(origin, commit_sha=commit_sha),
    )
    coverage = CheckCoverage(
        applicable_checks=len(results),
        executed_checks=sum(result.status == "success" for result in results),
        failed_checks=sum(result.status in ("error", "partial_failure") for result in results),
        skipped_checks=sum(result.status in ("unavailable", "timeout") for result in results),
    )
    score = calculate_observed_score(
        tuple(finding for result in results for finding in result.findings), coverage
    )
    limitations = (
        "External surface inspection uses the supplied origin's initial HTTP response "
        "and a bounded OWASP ZAP passive baseline spider when enabled.",
        "OWASP ZAP baseline mode performs bounded crawling and passive checks only; "
        "no active scan, port scan, authentication test, payload injection or exploit attempt "
        "is performed.",
        "DNS was checked before the request; production workers must enforce "
        "outbound network policy to prevent SSRF and DNS rebinding.",
        "A clean result is not proof that the website is secure.",
    )
    return AuditReport(
        source_kind="domain",
        repository=host,
        commit_sha=commit_sha,
        rules_digest="sha256:" + hashlib.sha256(b"grepurpl-domain-surface-builtin-1").hexdigest(),
        inventory=Inventory(0, 0, 0, (), (), (), False),
        retrieval=RetrievedRepository(host, commit_sha, "external-domain", 0, 0, ()),
        engines=results,
        coverage=coverage,
        score=score,
        limitations=limitations,
    )


def audit_repository_and_domain(
    repository_url: str,
    domain_url: str,
    *,
    rules_path: Path,
    workspace_parent: Path | None = None,
    engines: tuple[str, ...] = ALL_ENGINES,
    token: str | None = None,
) -> AuditReport:
    """Run source and external-surface assessments as one correlated report."""
    code_report = audit_public_repository(
        repository_url,
        rules_path=rules_path,
        workspace_parent=workspace_parent,
        engines=engines,
        token=token,
    )
    domain_report = audit_domain(domain_url)
    combined_engines = code_report.engines + domain_report.engines
    coverage = CheckCoverage(
        applicable_checks=(
            code_report.coverage.applicable_checks + domain_report.coverage.applicable_checks
        ),
        executed_checks=(
            code_report.coverage.executed_checks + domain_report.coverage.executed_checks
        ),
        failed_checks=(
            code_report.coverage.failed_checks + domain_report.coverage.failed_checks
        ),
        skipped_checks=(
            code_report.coverage.skipped_checks + domain_report.coverage.skipped_checks
        ),
    )
    excluded = code_report.non_scored_findings
    findings = tuple(item for engine in combined_engines for item in engine.findings)
    score = calculate_observed_score(
        tuple(item for item in findings if item not in excluded), coverage
    )
    digest = hashlib.sha256(
        f"{code_report.rules_digest}|{domain_report.rules_digest}".encode()
    ).hexdigest()
    return AuditReport(
        source_kind="github_domain",
        repository=code_report.repository,
        commit_sha=code_report.commit_sha,
        rules_digest="sha256:" + digest,
        inventory=code_report.inventory,
        retrieval=code_report.retrieval,
        engines=combined_engines,
        coverage=coverage,
        score=score,
        limitations=code_report.limitations + domain_report.limitations + (
            f"External surface assessment target: {domain_report.repository}.",
        ),
        language_check_coverage=code_report.language_check_coverage,
        non_scored_findings=excluded,
    )


def audit_public_repository(
    url: str,
    *,
    rules_path: Path,
    workspace_parent: Path | None = None,
    engines: tuple[str, ...] = ALL_ENGINES,
    token: str | None = None,
) -> AuditReport:
    """Run static-only checks on a GitHub snapshot; private ones need a read token."""
    repository = parse_public_github_url(url)
    rules, digest = _validated_rules(rules_path)
    with tempfile.TemporaryDirectory(dir=workspace_parent) as temporary:
        workspace = Path(temporary) / "source"
        retrieved = fetch_public_repository(
            repository, workspace, token=token, allow_private=token is not None
        )
        return _assess(
            source_kind="github",
            workspace=workspace,
            retrieved=retrieved,
            rules_path=rules,
            rules_digest=digest,
            selected_engines=engines,
        )


def audit_zip_archive(
    archive: Path,
    *,
    rules_path: Path,
    workspace_parent: Path | None = None,
    engines: tuple[str, ...] = ALL_ENGINES,
) -> AuditReport:
    """Run static-only checks on an uploaded ZIP archive."""
    rules, digest = _validated_rules(rules_path)
    with tempfile.TemporaryDirectory(dir=workspace_parent) as temporary:
        workspace = Path(temporary) / "source"
        retrieved = extract_zip_archive(archive, workspace)
        return _assess(
            source_kind="zip",
            workspace=workspace,
            retrieved=retrieved,
            rules_path=rules,
            rules_digest=digest,
            selected_engines=engines,
        )


def audit_directory(
    directory: Path,
    *,
    rules_path: Path,
    workspace_parent: Path | None = None,
    engines: tuple[str, ...] = ALL_ENGINES,
) -> AuditReport:
    """Run static-only checks on a local folder (copied into an isolated workspace)."""
    rules, digest = _validated_rules(rules_path)
    with tempfile.TemporaryDirectory(dir=workspace_parent) as temporary:
        workspace = Path(temporary) / "source"
        retrieved = snapshot_directory(directory, workspace)
        return _assess(
            source_kind="directory",
            workspace=workspace,
            retrieved=retrieved,
            rules_path=rules,
            rules_digest=digest,
            selected_engines=engines,
        )


def report_to_dict(report: AuditReport) -> dict[str, object]:
    """Convert report to JSON-compatible primitive data."""
    data: dict[str, object] = {"schema_version": REPORT_SCHEMA_VERSION}
    data.update(asdict(report))
    # Expose a stable top-level collection for API clients and persistence
    # adapters; per-engine results remain available for provenance/debugging.
    data["findings"] = [asdict(finding) for finding in report.findings]
    data["non_scored_findings"] = [asdict(finding) for finding in report.non_scored_findings]
    data["non_scored_findings_count"] = len(report.non_scored_findings)
    data["language_check_coverage"] = report.language_check_coverage
    return data
