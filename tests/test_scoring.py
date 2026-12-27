from __future__ import annotations

import pytest

from cerbere_flow.models import (
    CheckCoverage,
    Evidence,
    Finding,
    FindingStatus,
    Severity,
)
from cerbere_flow.scoring import SCORE_MODEL_VERSION, calculate_observed_score


def finding(
    finding_id: str,
    severity: Severity,
    status: FindingStatus,
) -> Finding:
    return Finding(
        finding_id=finding_id,
        title=f"Test {finding_id}",
        severity=severity,
        status=status,
        evidence=Evidence(
            source="test",
            rule_id="TEST-001",
            scanner_version="0.1.0",
            commit_sha="a" * 40,
            evidence_hash=f"sha256:{finding_id}",
            file_path="src/example.py",
            start_line=1,
        ),
    )


def test_confirmed_findings_reduce_score_deterministically() -> None:
    coverage = CheckCoverage(applicable_checks=10, executed_checks=10)
    findings = [
        finding("critical-1", Severity.CRITICAL, FindingStatus.CONFIRMED),
        finding("medium-1", Severity.MEDIUM, FindingStatus.CONFIRMED),
    ]

    first = calculate_observed_score(findings, coverage)
    second = calculate_observed_score(findings, coverage)

    assert first == second
    assert first.score == 52
    assert first.score_status == "ready"
    assert first.risk_points == 48
    assert first.score_model_version == SCORE_MODEL_VERSION


def test_incomplete_coverage_withholds_numeric_score() -> None:
    result = calculate_observed_score(
        [],
        CheckCoverage(applicable_checks=4, executed_checks=3, skipped_checks=1),
    )

    assert result.score is None
    assert result.score_status == "incomplete_coverage"
    assert result.rule_execution_ratio == 0.75


def test_unresolved_signals_withhold_numeric_score() -> None:
    result = calculate_observed_score(
        [
            finding("signal-1", Severity.HIGH, FindingStatus.DETECTED),
            finding("signal-2", Severity.HIGH, FindingStatus.INDETERMINATE),
        ],
        CheckCoverage(applicable_checks=2, executed_checks=2),
    )

    assert result.score is None
    assert result.score_status == "unresolved_signals"
    assert result.confirmed_findings == 0
    assert result.unconfirmed_signals == 2


def test_false_positives_do_not_reduce_score() -> None:
    result = calculate_observed_score(
        [finding("fp-1", Severity.CRITICAL, FindingStatus.FALSE_POSITIVE)],
        CheckCoverage(applicable_checks=1, executed_checks=1),
    )

    assert result.score == 100
    assert result.score_status == "ready"
    assert result.excluded_false_positives == 1


def test_unknown_severity_withholds_numeric_score() -> None:
    result = calculate_observed_score(
        [finding("unknown-1", Severity.UNKNOWN, FindingStatus.CONFIRMED)],
        CheckCoverage(applicable_checks=1, executed_checks=1),
    )

    assert result.score is None
    assert result.score_status == "unknown_severity"
    assert result.confirmed_findings == 1


def test_duplicate_finding_ids_are_rejected() -> None:
    item = finding("same", Severity.HIGH, FindingStatus.CONFIRMED)

    with pytest.raises(ValueError, match="duplicate finding_id"):
        calculate_observed_score(
            [item, item],
            CheckCoverage(applicable_checks=1, executed_checks=1),
        )


def test_invalid_coverage_is_rejected() -> None:
    with pytest.raises(ValueError, match="cannot exceed"):
        CheckCoverage(applicable_checks=2, executed_checks=2, failed_checks=1)


def test_missing_severity_weight_is_rejected() -> None:
    with pytest.raises(ValueError, match="every Severity"):
        calculate_observed_score(
            [],
            CheckCoverage(applicable_checks=0, executed_checks=0),
            weights={Severity.HIGH: 1},
        )


def test_negative_weights_are_rejected() -> None:
    from cerbere_flow.scoring import DEFAULT_SEVERITY_WEIGHTS

    weights = dict(DEFAULT_SEVERITY_WEIGHTS)
    weights[Severity.HIGH] = -1
    with pytest.raises(ValueError, match="cannot be negative"):
        calculate_observed_score(
            [],
            CheckCoverage(applicable_checks=1, executed_checks=1),
            weights=weights,
        )



def test_test_and_demo_findings_remain_visible_but_are_not_scored() -> None:
    from cerbere_flow.audit import _is_test_or_demo_path

    assert _is_test_or_demo_path("tests/fixtures/leaked_secret.py")
    assert _is_test_or_demo_path("examples/demo/app.js")
    assert not _is_test_or_demo_path("src/app.py")


def test_legacy_rule_coverage_constructor_remains_compatible() -> None:
    from cerbere_flow.models import RuleCoverage

    legacy = RuleCoverage(applicable_rules=2, executed_rules=1, skipped_rules=1)
    assert legacy.execution_ratio == 0.5
