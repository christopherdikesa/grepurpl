"""Before/after remediation verification.

Compares two audit reports produced with the *same* rule pack and reports how
many of the baseline findings are gone, how many remain and how many were
introduced by the change. This is a statement about the executed checks only:
it is never "the code is now X% secure".
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass

from cerbere_flow.models import Severity
from cerbere_flow.scoring import DEFAULT_SEVERITY_WEIGHTS

# Keep supported versions in sync with audit.REPORT_SCHEMA_VERSION. Schema 4 records
# Trivy database provenance; schema 5 renames rule coverage fields; schema 6 expands
# the default scanner set and domain assessment evidence.
SUPPORTED_SCHEMA_VERSIONS = {1, 2, 3, 4, 5, 6}


@dataclass(frozen=True, slots=True)
class RemediationReport:
    status: str  # verified | partially_verified | regressions_detected |
                  # no_baseline_findings | not_comparable
    baseline_findings: int
    resolved_findings: int
    remaining_findings: int
    introduced_findings: int
    effectiveness_percent: float | None
    detected_risk_points_before: int | None
    detected_risk_points_after: int | None
    net_risk_reduction_percent: float | None
    caveats: tuple[str, ...]
    interpretation: str


_INTERPRETATION = (
    "Share of baseline detections no longer reported by the same rule pack. "
    "It covers only the executed checks and is not a measure of overall security."
)


def _engines(report: Mapping[str, object]) -> list[Mapping[str, object]]:
    engines = report.get("engines")
    if not isinstance(engines, (list, tuple)):
        raise ValueError("Report has no engines list")
    return [e for e in engines if isinstance(e, Mapping)]


def _findings(report: Mapping[str, object]) -> list[Mapping[str, object]]:
    items: list[Mapping[str, object]] = []
    for engine in _engines(report):
        raw = engine.get("findings")
        if isinstance(raw, (list, tuple)):
            items.extend(f for f in raw if isinstance(f, Mapping))
    return items


def _fingerprint(finding: Mapping[str, object]) -> str:
    evidence = finding.get("evidence")
    value = evidence.get("fingerprint") if isinstance(evidence, Mapping) else None
    if not isinstance(value, str) or not value:
        raise ValueError("Finding without fingerprint; re-run the audit with this version")
    return value


def _points(findings: list[Mapping[str, object]]) -> int:
    total = 0
    for finding in findings:
        severity = Severity.__members__.get(str(finding.get("severity", "unknown")).upper(),
                                            Severity.UNKNOWN)
        total += DEFAULT_SEVERITY_WEIGHTS[severity]
    return total


def _not_comparable(reason: str, *caveats: str) -> RemediationReport:
    return RemediationReport(
        status="not_comparable", baseline_findings=0, resolved_findings=0,
        remaining_findings=0, introduced_findings=0, effectiveness_percent=None,
        detected_risk_points_before=None, detected_risk_points_after=None,
        net_risk_reduction_percent=None, caveats=(reason, *caveats),
        interpretation=_INTERPRETATION,
    )


def compare_reports(
    before: Mapping[str, object],
    after: Mapping[str, object],
    *,
    require_full_coverage: bool = True,
) -> RemediationReport:
    """Compare two ``report_to_dict`` outputs. Never raises for incomparable reports."""
    for name, report in (("before", before), ("after", after)):
        if report.get("schema_version") not in SUPPORTED_SCHEMA_VERSIONS:
            raise ValueError(f"Unsupported or missing schema_version in '{name}' report")
    before_digest, after_digest = before.get("rules_digest"), after.get("rules_digest")
    if (
        not isinstance(before_digest, str) or not before_digest
        or not isinstance(after_digest, str) or not after_digest
    ):
        return _not_comparable("A Semgrep rule-pack digest is missing.")
    if before_digest != after_digest:
        return _not_comparable("The two audits used different Semgrep rule packs.")
    if {str(e.get("engine")) for e in _engines(before)} != {
        str(e.get("engine")) for e in _engines(after)
    }:
        return _not_comparable("The two audits ran different sets of engines.")
    for name, report in (("before", before), ("after", after)):
        failed = [
            f"{e.get('engine')} [{e.get('status')}: {str(e.get('error') or 'no detail')[:250]}]"
            for e in _engines(report) if e.get("status") != "success"
        ]
        if failed or not _engines(report):
            # An engine that failed after the fix would look like a perfect fix.
            return _not_comparable(
                f"Engine(s) did not complete successfully in the '{name}' audit: "
                + (", ".join(failed) or "no engine recorded") + "."
            )

    before_items, after_items = _findings(before), _findings(after)
    before_count = Counter(_fingerprint(f) for f in before_items)
    after_count = Counter(_fingerprint(f) for f in after_items)
    resolved = sum((before_count - after_count).values())
    introduced = sum((after_count - before_count).values())
    baseline = len(before_items)

    caveats: list[str] = []
    all_engines = _engines(before) + _engines(after)
    for engine in all_engines:
        version = engine.get("version")
        if (
            not isinstance(version, str)
            or not version.strip()
            or version.strip().lower() == "unknown"
        ):
            return _not_comparable("An engine version was not recorded.")
    for report in (before, after):
        schema_version = report.get("schema_version")
        if isinstance(schema_version, int) and schema_version >= 4:
            for engine in _engines(report):
                if engine.get("engine") == "trivy" and not all(
                    isinstance(engine.get(key), str) and engine.get(key)
                    for key in ("database_version", "database_updated_at", "database_next_update")
                ):
                    return _not_comparable("Trivy database provenance is missing.")

    def engine_identity(
        engine: Mapping[str, object]
    ) -> tuple[str, str, str | None, str | None, str | None]:
        name = str(engine.get("engine"))
        return (
            name,
            str(engine.get("version")),
            (
                str(engine.get("database_version"))
                if name == "trivy" and engine.get("database_version") is not None else None
            ),
            (
                str(engine.get("database_updated_at"))
                if name == "trivy" and engine.get("database_updated_at") is not None else None
            ),
            (
                str(engine.get("database_next_update"))
                if name == "trivy" and engine.get("database_next_update") is not None else None
            ),
        )
    versions_before = {engine_identity(e) for e in _engines(before)}
    versions_after = {engine_identity(e) for e in _engines(after)}
    if versions_before != versions_after:
        return _not_comparable(
            "The two audits used different engine or Trivy database versions; "
            "results are not strictly comparable."
        )
    for name, report in (("before", before), ("after", after)):
        score = report.get("score")
        schema_version = report.get("schema_version")
        score_status = score.get("score_status") if isinstance(score, Mapping) else None
        if score_status == "incomplete_coverage" and require_full_coverage:
            return _not_comparable(
                f"The '{name}' audit has incomplete coverage; remediation cannot be verified."
            )
        if isinstance(schema_version, int) and schema_version >= 4:
            if not isinstance(score_status, str) or not score_status:
                return _not_comparable(f"The '{name}' audit is missing score coverage metadata.")
        if isinstance(score_status, str) and score_status in {
            "unresolved_signals", "unknown_severity"
        }:
            caveats.append(
                f"The '{name}' audit contains unresolved or unclassified static signals; "
                "comparison measures detection changes, not confirmed remediation."
            )
    if introduced:
        caveats.append(f"{introduced} new finding(s) appeared after the change (regressions).")

    points_before, points_after = _points(before_items), _points(after_items)
    net = (
        round(100 * (points_before - points_after) / points_before, 1)
        if points_before else None
    )
    remaining = baseline - resolved
    if baseline == 0:
        return RemediationReport(
            status="regressions_detected" if introduced else "no_baseline_findings",
            baseline_findings=0, resolved_findings=0, remaining_findings=0,
            introduced_findings=introduced, effectiveness_percent=None,
            detected_risk_points_before=points_before, detected_risk_points_after=points_after,
            net_risk_reduction_percent=net, caveats=tuple(caveats),
            interpretation=_INTERPRETATION,
        )
    if introduced:
        result_status = "regressions_detected"
    elif remaining:
        result_status = "partially_verified"
    else:
        result_status = "verified"
    return RemediationReport(
        status=result_status, baseline_findings=baseline, resolved_findings=resolved,
        remaining_findings=remaining, introduced_findings=introduced,
        effectiveness_percent=round(100 * resolved / baseline, 1),
        detected_risk_points_before=points_before, detected_risk_points_after=points_after,
        net_risk_reduction_percent=net, caveats=tuple(caveats),
        interpretation=_INTERPRETATION,
    )
