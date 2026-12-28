import json
from pathlib import Path

import pytest

from cerbere_flow.cli import compare_main
from cerbere_flow.verify import compare_reports


def finding(fp: str, severity: str = "high") -> dict[str, object]:
    return {"severity": severity, "evidence": {"fingerprint": fp}}


def report(
    findings: list[dict[str, object]],
    *,
    status: str = "success",
    rules: str = "sha256:r",
    version: str = "1.0",
) -> dict[str, object]:
    return {
        "schema_version": 1,
        "rules_digest": rules,
        "score": {"score_status": "ready"},
        "engines": [
            {"engine": "semgrep", "version": version, "status": status, "findings": findings}
        ],
    }


def test_effectiveness_percentage_and_regressions() -> None:
    before = report([finding("a"), finding("b"), finding("c"), finding("d", "medium")])
    after = report([finding("d", "medium"), finding("new", "low")])
    result = compare_reports(before, after)
    assert result.status == "regressions_detected"
    assert result.baseline_findings == 4
    assert result.resolved_findings == 3
    assert result.remaining_findings == 1
    assert result.introduced_findings == 1
    assert result.effectiveness_percent == 75.0
    # before: 20+20+20+8 = 68 ; after: 8+2 = 10
    assert (result.detected_risk_points_before, result.detected_risk_points_after) == (68, 10)
    assert result.net_risk_reduction_percent == 85.3
    assert any("regression" in c for c in result.caveats)


def test_identical_duplicate_findings_are_counted_individually() -> None:
    before = report([finding("same"), finding("same")])
    after = report([finding("same")])
    result = compare_reports(before, after)
    assert result.resolved_findings == 1
    assert result.effectiveness_percent == 50.0


def test_failed_engine_after_fix_is_never_a_perfect_fix() -> None:
    result = compare_reports(report([finding("a")]), report([], status="timeout"))
    assert result.status == "not_comparable"
    assert result.effectiveness_percent is None


def test_different_rule_packs_are_not_comparable() -> None:
    result = compare_reports(report([finding("a")]), report([], rules="sha256:other"))
    assert result.status == "not_comparable"


def test_no_baseline_findings_has_no_percentage() -> None:
    result = compare_reports(report([]), report([finding("x")]))
    assert result.status == "regressions_detected"
    assert result.effectiveness_percent is None
    assert result.introduced_findings == 1


def test_engine_version_change_is_not_comparable() -> None:
    result = compare_reports(report([finding("a")]), report([], version="2.0"))
    assert result.status == "not_comparable"
    assert result.effectiveness_percent is None


def test_partial_remediation_is_not_marked_fully_verified() -> None:
    result = compare_reports(report([finding("a"), finding("b")]), report([finding("b")]))
    assert result.status == "partially_verified"
    assert result.remaining_findings == 1
    assert result.introduced_findings == 0


def test_clean_baseline_with_new_finding_is_a_regression() -> None:
    result = compare_reports(report([]), report([finding("new")]))
    assert result.status == "regressions_detected"
    assert result.introduced_findings == 1


def test_missing_fingerprint_and_schema_are_rejected() -> None:
    with pytest.raises(ValueError, match="fingerprint"):
        compare_reports(report([{"severity": "high", "evidence": {}}]), report([]))
    with pytest.raises(ValueError, match="schema_version"):
        compare_reports({"engines": []}, report([]))


def test_compare_cli_round_trip(tmp_path: Path) -> None:
    (tmp_path / "b.json").write_text(json.dumps(report([finding("a")])), encoding="utf-8")
    (tmp_path / "a.json").write_text(json.dumps(report([])), encoding="utf-8")
    out = tmp_path / "out.json"
    code = compare_main([str(tmp_path / "b.json"), str(tmp_path / "a.json"), "--output", str(out)])
    assert code == 0
    assert json.loads(out.read_text(encoding="utf-8"))["effectiveness_percent"] == 100.0
    assert compare_main([str(tmp_path / "missing.json"), str(tmp_path / "a.json")]) == 1


def test_compare_accepts_the_schema_the_audit_actually_emits() -> None:
    """Remediation comparison must accept the current audit report schema."""
    from cerbere_flow.audit import REPORT_SCHEMA_VERSION
    from cerbere_flow.verify import SUPPORTED_SCHEMA_VERSIONS

    assert REPORT_SCHEMA_VERSION in SUPPORTED_SCHEMA_VERSIONS


def test_compare_works_on_a_real_report_end_to_end(tmp_path: Path, monkeypatch) -> None:
    import cerbere_flow.audit as audit
    from cerbere_flow.audit import audit_directory, report_to_dict
    from cerbere_flow.engines import EngineResult

    monkeypatch.setattr(
        audit, "run_semgrep", lambda *a, **k: EngineResult("semgrep", "1", "success", ())
    )
    project = tmp_path / "p"
    project.mkdir()
    (project / "a.py").write_text("x = 1\n", encoding="utf-8")
    rules = tmp_path / "rules.yml"
    rules.write_text("rules: []\n", encoding="utf-8")
    report = report_to_dict(audit_directory(project, rules_path=rules, engines=("semgrep",)))
    result = compare_reports(json.loads(json.dumps(report, default=str)), report)
    # This fixture deliberately selects only Semgrep, so incomplete coverage blocks verification.
    assert result.status == "not_comparable"
    assert any("incomplete coverage" in caveat for caveat in result.caveats)


def test_missing_engine_version_is_not_comparable() -> None:
    before = report([finding("a")])
    after = report([])
    after["engines"][0].pop("version")
    result = compare_reports(before, after)
    assert result.status == "not_comparable"
    assert result.effectiveness_percent is None


def test_missing_rule_digest_is_not_comparable() -> None:
    before = report([finding("a")])
    after = report([])
    before.pop("rules_digest")
    after.pop("rules_digest")
    result = compare_reports(before, after)
    assert result.status == "not_comparable"
    assert result.effectiveness_percent is None


def trivy_report(updated_at: str, findings: list[dict[str, object]]) -> dict[str, object]:
    return {
        "schema_version": 4,
        "rules_digest": "sha256:r",
        "score": {"score_status": "ready"},
        "engines": [{
            "engine": "trivy",
            "version": "0.77.0",
            "database_version": "2",
            "database_updated_at": updated_at,
            "database_next_update": "2026-12-25T00:00:00+00:00",
            "status": "success",
            "findings": findings,
        }],
    }


def test_trivy_database_update_must_match_for_verification() -> None:
    before = trivy_report("2026-12-23T00:00:00+00:00", [finding("CVE-1")])
    after = trivy_report("2026-12-24T00:00:00+00:00", [])
    result = compare_reports(before, after)
    assert result.status == "not_comparable"
    assert result.effectiveness_percent is None


def test_trivy_database_provenance_is_required_for_schema_four() -> None:
    before = trivy_report("2026-12-23T00:00:00+00:00", [finding("CVE-1")])
    after = trivy_report("2026-12-23T00:00:00+00:00", [])
    after["engines"][0].pop("database_updated_at")
    result = compare_reports(before, after)
    assert result.status == "not_comparable"
    assert result.effectiveness_percent is None


def test_fully_resolved_baseline_with_two_new_findings_is_still_a_regression() -> None:
    before = report([finding("old-a"), finding("old-b")])
    after = report([finding("new-a"), finding("new-b")])
    result = compare_reports(before, after)
    assert result.status == "regressions_detected"
    assert result.resolved_findings == 2
    assert result.remaining_findings == 0
    assert result.introduced_findings == 2
    assert result.effectiveness_percent == 100.0


def test_incomplete_coverage_never_produces_verified_status() -> None:
    before = trivy_report("2026-12-23T00:00:00+00:00", [finding("old")])
    after = trivy_report("2026-12-23T00:00:00+00:00", [])
    after["score"] = {"score_status": "incomplete_coverage"}
    result = compare_reports(before, after)
    assert result.status == "not_comparable"
    assert result.effectiveness_percent is None


def test_complete_scan_can_compare_unresolved_static_signals_with_caveat() -> None:
    before = trivy_report("2026-12-23T00:00:00+00:00", [finding("old")])
    after = trivy_report("2026-12-23T00:00:00+00:00", [])
    before["score"] = {"score_status": "unresolved_signals"}
    after["score"] = {"score_status": "unresolved_signals"}
    result = compare_reports(before, after)
    assert result.status == "verified"
    assert any("detection changes" in caveat for caveat in result.caveats)
