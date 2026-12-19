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
    resolved_rules_path = rules_path.resolve()
    if not resolved_rules_path.is_file():
        raise ValueError(f"Semgrep rules file does not exist: {resolved_rules_path}")
    with tempfile.TemporaryDirectory(dir=workspace_parent) as temporary:
        workspace = Path(temporary) / "source"
        retrieved = fetch_public_repository(repository, workspace)
        inventory = build_inventory(workspace)
        semgrep = run_semgrep(
            workspace,
            commit_sha=retrieved.commit_sha,
            config_path=resolved_rules_path,
        )
        trivy = run_trivy_filesystem(
            workspace,
            commit_sha=retrieved.commit_sha,
        )
        engines = (semgrep, trivy)
        findings = tuple(item for engine in engines for item in engine.findings)

        # This first ruleset contains Python-only Semgrep rules. A repository
        # containing other languages is therefore only partially covered.
        unsupported_languages = set(inventory.languages) - {"python", "json", "yaml"}
        incomplete_source = bool(
            retrieved.skipped_files or inventory.truncated or unsupported_languages
            or not inventory.languages
        )
        applicable_checks = len(engines) + 1  # The third check is source-scope completeness.
        executed_checks = sum(engine.status == "success" for engine in engines)
        failed_checks = sum(engine.status in ("error", "partial_failure") for engine in engines)
        skipped_checks = sum(engine.status in ("unavailable", "timeout") for engine in engines)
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
            "Static analysis only; repository code and build scripts were not executed.",
            "Dynamic exploitability validation was not performed.",
            "Gitleaks secret scanning is not yet integrated and was not performed.",
            "The result covers only the configured local Semgrep rules and "
            "Trivy filesystem checks.",
            "The initial Semgrep ruleset is narrow and currently targets selected Python patterns.",
            "A clean result is not proof that the repository is secure.",
        ]
        if retrieved.skipped_files:
            limitations.append("Some repository files were skipped due to safety limits.")
        if inventory.truncated:
            limitations.append("Source inventory reached a configured size or file-count limit.")
        if unsupported_languages:
            limitations.append(
                "Languages outside the current Semgrep rule scope were found: "
                + ", ".join(sorted(unsupported_languages))
            )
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
