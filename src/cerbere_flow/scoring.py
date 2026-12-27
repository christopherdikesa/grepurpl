"""Deterministic, versioned scoring primitive.

The weights in v0.1 are engineering defaults for tests and internal iteration.
They are NOT an industry standard, CVSS replacement, compliance score, or
proof that a repository is secure. Do not publish this score until the model
has been calibrated against a labelled benchmark corpus.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from cerbere_flow.models import CheckCoverage, Finding, FindingStatus, RuleCoverage, Severity

SCORE_MODEL_VERSION = "observed-risk-v0.1"

DEFAULT_SEVERITY_WEIGHTS: Mapping[Severity, int] = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 20,
    Severity.MEDIUM: 8,
    Severity.LOW: 2,
    Severity.INFO: 0,
    Severity.UNKNOWN: 0,
}


@dataclass(frozen=True, slots=True)
class ScoreResult:
    score: int | None
    score_status: str
    risk_points: int
    confirmed_findings: int
    unconfirmed_signals: int
    excluded_false_positives: int
    rule_execution_ratio: float | None
    score_model_version: str
    interpretation: str


def calculate_observed_score(
    findings: tuple[Finding, ...] | list[Finding],
    coverage: CheckCoverage | RuleCoverage,
    *,
    weights: Mapping[Severity, int] = DEFAULT_SEVERITY_WEIGHTS,
) -> ScoreResult:
    """Calculate a reproducible observed-risk score.

    A numeric score is withheld unless every applicable rule completed and
    every detected signal has been resolved. Unknown-severity confirmed
    findings also block scoring. This avoids presenting incomplete evidence
    as a reassuring 100/100.
    """
    if set(weights) != set(Severity):
        raise ValueError("weights must define every Severity")
    if any(weight < 0 for weight in weights.values()):
        raise ValueError("severity weights cannot be negative")

    seen_ids: set[str] = set()
    risk_points = 0
    confirmed = 0
    unconfirmed = 0
    false_positives = 0
    unknown_severity = False

    for finding in findings:
        if finding.finding_id in seen_ids:
            raise ValueError(f"duplicate finding_id: {finding.finding_id}")
        seen_ids.add(finding.finding_id)

        if finding.status is FindingStatus.CONFIRMED:
            confirmed += 1
            if finding.severity is Severity.UNKNOWN:
                unknown_severity = True
            else:
                risk_points += weights[finding.severity]
        elif finding.status is FindingStatus.FALSE_POSITIVE:
            false_positives += 1
        else:
            unconfirmed += 1

    if coverage.execution_ratio != 1.0:
        score_status = "incomplete_coverage"
    elif unconfirmed:
        score_status = "unresolved_signals"
    elif unknown_severity:
        score_status = "unknown_severity"
    else:
        score_status = "ready"

    score = (
        max(0, 100 - min(100, risk_points))
        if score_status == "ready"
        else None
    )
    return ScoreResult(
        score=score,
        score_status=score_status,
        risk_points=risk_points,
        confirmed_findings=confirmed,
        unconfirmed_signals=unconfirmed,
        excluded_false_positives=false_positives,
        rule_execution_ratio=coverage.execution_ratio,
        score_model_version=SCORE_MODEL_VERSION,
        interpretation=(
            "Observed-risk score for the executed rule set only. "
            "It is not a guarantee of security or a measure of total application risk."
        ),
    )
