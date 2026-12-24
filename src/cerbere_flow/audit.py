"""Orchestration for static-only assessments of a repository, archive or folder."""

from __future__ import annotations

import hashlib
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

from cerbere_flow.engines import (
    EngineResult,
    run_gitleaks,
    run_semgrep,
    run_trivy_filesystem,
)
from cerbere_flow.github import RetrievedRepository, fetch_public_repository
from cerbere_flow.inventory import Inventory, build_inventory
from cerbere_flow.models import Finding, RuleCoverage
from cerbere_flow.repository import parse_public_github_url
from cerbere_flow.scoring import ScoreResult, calculate_observed_score
from cerbere_flow.sources import extract_zip_archive, snapshot_directory

REPORT_SCHEMA_VERSION = 2
ALL_ENGINES = ("semgrep", "trivy", "gitleaks")


@dataclass(frozen=True, slots=True)
class AuditReport:
    source_kind: str  # "github" | "zip" | "directory"
    repository: str
    commit_sha: str  # commit SHA for GitHub, "sha256:<digest>" for zip/directory
    rules_digest: str
    inventory: Inventory
    retrieval: RetrievedRepository
    engines: tuple[EngineResult, ...]
    coverage: RuleCoverage
    score: ScoreResult
    limitations: tuple[str, ...]

    @property
    def findings(self) -> tuple[Finding, ...]:
        """Flatten scanner results into the canonical, evidence-backed finding set."""
        return tuple(finding for engine in self.engines for finding in engine.findings)


def _validated_rules(rules_path: Path) -> tuple[Path, str]:
    resolved = rules_path.resolve()
    if not resolved.is_file():
        raise ValueError(f"Semgrep rules file does not exist: {resolved}")
    return resolved, "sha256:" + hashlib.sha256(resolved.read_bytes()).hexdigest()


def _assess(
    *,
    source_kind: str,
    workspace: Path,
    retrieved: RetrievedRepository,
    rules_path: Path,
    rules_digest: str,
    selected_engines: tuple[str, ...] = ALL_ENGINES,
) -> AuditReport:
    unknown = set(selected_engines) - set(ALL_ENGINES)
    if unknown or not selected_engines:
        raise ValueError(f"Engines must be a non-empty subset of {ALL_ENGINES}")
    inventory = build_inventory(workspace)
    results: list[EngineResult] = []
    if "semgrep" in selected_engines:
        results.append(
            run_semgrep(workspace, commit_sha=retrieved.commit_sha, config_path=rules_path)
        )
    if "trivy" in selected_engines:
        results.append(run_trivy_filesystem(workspace, commit_sha=retrieved.commit_sha))
    if "gitleaks" in selected_engines:
        results.append(run_gitleaks(workspace, commit_sha=retrieved.commit_sha))
    engines = tuple(results)
    deselected = [name for name in ALL_ENGINES if name not in selected_engines]
    findings = tuple(item for engine in engines for item in engine.findings)

    # The Semgrep rules only target Python. A source containing other languages
    # is therefore only partially covered.
    unsupported_languages = set(inventory.languages) - {"python", "json", "yaml"}
    incomplete_source = bool(
        retrieved.skipped_files
        or inventory.truncated
        or unsupported_languages
        or not inventory.languages
    )
    # One check per known engine plus source-scope completeness. An engine the
    # caller deselected still counts as applicable-but-skipped: the numeric score
    # stays withheld rather than implying full coverage.
    applicable_checks = len(ALL_ENGINES) + 1
    executed_checks = sum(engine.status == "success" for engine in engines)
    failed_checks = sum(engine.status in ("error", "partial_failure") for engine in engines)
    skipped_checks = sum(engine.status in ("unavailable", "timeout") for engine in engines)
    skipped_checks += len(deselected)
    if incomplete_source:
        skipped_checks += 1
    else:
        executed_checks += 1
    coverage = RuleCoverage(
        applicable_rules=applicable_checks,
        executed_rules=executed_checks,
        failed_rules=failed_checks,
        skipped_rules=skipped_checks,
    )
    score = calculate_observed_score(findings, coverage)
    limitations = [
        "Static analysis only; source code and build scripts were not executed.",
        "Dynamic exploitability validation was not performed.",
        "Python taint flows are static investigation signals; they are not confirmed "
        "vulnerabilities and are not included in the observed-risk score.",
        "Secret scanning covers the current files only (no git history) and the built-in "
        "Gitleaks rules; secret values are redacted and never stored.",
        "The result covers only the configured local Semgrep rules, Trivy filesystem "
        "checks and Gitleaks secret rules.",
        "The Semgrep ruleset is narrow and currently targets selected Python patterns.",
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
    )


def audit_public_repository(
    url: str,
    *,
    rules_path: Path,
    workspace_parent: Path | None = None,
    engines: tuple[str, ...] = ALL_ENGINES,
) -> AuditReport:
    """Run static-only checks on a public GitHub repository snapshot."""
    repository = parse_public_github_url(url)
    rules, digest = _validated_rules(rules_path)
    with tempfile.TemporaryDirectory(dir=workspace_parent) as temporary:
        workspace = Path(temporary) / "source"
        retrieved = fetch_public_repository(repository, workspace)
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
    return data
