"""Orchestration for a first static-only repository assessment."""

from __future__ import annotations

import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

from cerbere_flow.engines import EngineResult, run_semgrep, run_trivy_filesystem
from cerbere_flow.github import RetrievedRepository, fetch_public_repository
from cerbere_flow.inventory import Inventory, build_inventory
from cerbere_flow.models import RuleCoverage
from cerbere_flow.repository import parse_public_github_url
from cerbere_flow.scoring import ScoreResult, calculate_observed_score


@dataclass(frozen=True, slots=True)
class AuditReport:
    repository: str
    commit_sha: str
    inventory: Inventory
    retrieval: RetrievedRepository
    engines: tuple[EngineResult, ...]
    coverage: RuleCoverage
    score: ScoreResult
    limitations: tuple[str, ...]


def audit_public_repository(
    url: str,
    *,
    rules_path: Path,
    workspace_parent: Path | None = None,
) -> AuditReport:
    """Run static-only checks on a public GitHub repository snapshot."""
    repository = parse_public_github_url(url)
    with tempfile.TemporaryDirectory(dir=workspace_parent) as temporary:
        workspace = Path(temporary) / "source"
        retrieved = fetch_public_repository(repository, workspace)
        inventory = build_inventory(workspace)
        semgrep = run_semgrep(
            workspace,
            commit_sha=retrieved.commit_sha,
            config_path=rules_path,
        )
        trivy = run_trivy_filesystem(
            workspace,
            commit_sha=retrieved.commit_sha,
        )
        engines = (semgrep, trivy)
        findings = tuple(item for engine in engines for item in engine.findings)
        applicable_checks = len(engines)
        executed_checks = sum(engine.status == "success" for engine in engines)
        failed_checks = sum(engine.status in ("error", "partial_failure") for engine in engines)
        skipped_checks = sum(engine.status in ("unavailable", "timeout") for engine in engines)
        coverage = RuleCoverage(
            applicable_rules=applicable_checks,
            executed_rules=executed_checks,
            failed_rules=failed_checks,
            skipped_rules=skipped_checks,
        )
        score = calculate_observed_score(findings, coverage)
        limitations = [
            "Static analysis only; repository code and build scripts were not executed.",
            "Dynamic exploitability validation was not performed.",
            "The result covers only the configured local Semgrep rules and Trivy filesystem checks.",
            "A clean result is not proof that the repository is secure.",
        ]
        if retrieved.skipped_files:
            limitations.append("Some repository files were skipped due to safety limits.")
        if inventory.truncated:
            limitations.append("Source inventory reached a configured size or file-count limit.")
        if not inventory.languages:
            limitations.append("No supported programming language was identified.")
        return AuditReport(
            repository=repository.full_name,
            commit_sha=retrieved.commit_sha,
            inventory=inventory,
            retrieval=retrieved,
            engines=engines,
            coverage=coverage,
            score=score,
            limitations=tuple(limitations),
        )


def report_to_dict(report: AuditReport) -> dict[str, object]:
    """Convert report to JSON-compatible primitive data."""
    return asdict(report)
