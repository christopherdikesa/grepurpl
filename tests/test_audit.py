import json
import zipfile
from pathlib import Path

import cerbere_flow.audit as audit
from cerbere_flow.audit import audit_directory, audit_zip_archive, report_to_dict
from cerbere_flow.cli import main
from cerbere_flow.engines import EngineResult
from cerbere_flow.models import Evidence, Finding, FindingStatus, Severity


def _stub_engines(monkeypatch) -> None:
    ok = "success"
    monkeypatch.setattr(
        audit, "run_semgrep", lambda *a, **k: EngineResult("semgrep", "1", ok, ())
    )
    monkeypatch.setattr(
        audit, "run_trivy_filesystem", lambda *a, **k: EngineResult("trivy", "1", ok, ())
    )
    monkeypatch.setattr(
        audit, "run_gitleaks", lambda *a, **k: EngineResult("gitleaks", "1", ok, ())
    )
    monkeypatch.setattr(
        audit, "run_hardening_checks", lambda *a, **k: EngineResult("hardening", "1", ok, ())
    )
    monkeypatch.setattr(
        audit, "run_checkov", lambda *a, **k: EngineResult("checkov", "1", ok, ())
    )
    monkeypatch.setattr(
        audit, "run_osv_scanner", lambda *a, **k: EngineResult("osv", "1", ok, ())
    )
    monkeypatch.setattr(
        audit, "run_zizmor", lambda *a, **k: EngineResult("zizmor", "1", ok, ())
    )


def _rules(tmp_path: Path) -> Path:
    rules = tmp_path / "rules.yml"
    rules.write_text(
        "rules:\n"
        "  - id: test.python.eval\n"
        "    languages: [python]\n"
        "    severity: WARNING\n"
        "    message: test\n"
        "    pattern: eval($X)\n",
        encoding="utf-8",
    )
    return rules


def test_zip_audit_report_is_json_serialisable_and_versioned(tmp_path: Path, monkeypatch) -> None:
    _stub_engines(monkeypatch)
    archive = tmp_path / "app.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("main.py", "print('ok')\n")
    report = audit_zip_archive(archive, rules_path=_rules(tmp_path))
    data = report_to_dict(report)
    json.dumps(data, default=str)
    assert data["schema_version"] == 6
    assert report.source_kind == "zip"
    assert report.rules_digest.startswith("sha256:")
    assert report.score.score_status == "ready"
    assert report.score.score == 100


def test_unsuccessful_engine_is_listed_in_limitations(tmp_path: Path, monkeypatch) -> None:
    _stub_engines(monkeypatch)
    monkeypatch.setattr(
        audit, "run_trivy_filesystem",
        lambda *a, **k: EngineResult("trivy", "1", "unavailable", (), "Trivy not installed"),
    )
    project = tmp_path / "p"
    project.mkdir()
    (project / "a.py").write_text("x = 1\n", encoding="utf-8")
    report = audit_directory(project, rules_path=_rules(tmp_path))
    assert report.score.score is None
    assert any("trivy" in item and "unavailable" in item for item in report.limitations)


def test_cli_requires_exactly_one_source(tmp_path: Path, capsys) -> None:
    import pytest

    with pytest.raises(SystemExit):
        main(["--rules", str(_rules(tmp_path))])
    with pytest.raises(SystemExit):
        main(["https://github.com/a/b", "--zip", "x.zip"])


def test_cli_audits_a_zip_and_returns_exit_code(tmp_path: Path, monkeypatch) -> None:
    _stub_engines(monkeypatch)
    archive = tmp_path / "app.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("main.py", "print('ok')\n")
    out = tmp_path / "report.json"
    code = main(["--zip", str(archive), "--rules", str(_rules(tmp_path)), "--output", str(out)])
    assert code == 0
    assert json.loads(out.read_text(encoding="utf-8"))["source_kind"] == "zip"
    assert main(["--zip", str(tmp_path / "nope.zip"), "--rules", str(_rules(tmp_path))]) == 1


def test_deselected_engine_is_reported_and_keeps_score_withheld(
    tmp_path: Path, monkeypatch
) -> None:
    import pytest

    _stub_engines(monkeypatch)
    project = tmp_path / "p"
    project.mkdir()
    (project / "a.py").write_text("x = 1\n", encoding="utf-8")
    report = audit_directory(project, rules_path=_rules(tmp_path), engines=("semgrep",))
    assert [e.engine for e in report.engines] == ["semgrep"]
    assert report.score.score is None
    assert any("'trivy' was not selected" in item for item in report.limitations)
    with pytest.raises(ValueError, match="subset"):
        audit_directory(project, rules_path=_rules(tmp_path), engines=("nmap",))


def test_report_exposes_flattened_normalized_findings(
    tmp_path: Path, monkeypatch
) -> None:
    finding = Finding(
        finding_id="finding-1",
        title="Potential SQL injection",
        severity=Severity.HIGH,
        status=FindingStatus.DETECTED,
        description="User input reaches a SQL query.",
        evidence=Evidence(
            source="semgrep",
            rule_id="python.sql-injection",
            scanner_version="1.2.3",
            commit_sha="a" * 40,
            evidence_hash="sha256:" + "b" * 64,
            file_path="src/app.py",
            start_line=12,
            end_line=12,
            fingerprint="sha256:" + "c" * 64,
        ),
        cwe_ids=("CWE-89",),
    )
    _stub_engines(monkeypatch)
    monkeypatch.setattr(
        audit,
        "run_semgrep",
        lambda *a, **k: EngineResult("semgrep", "1.2.3", "success", (finding,)),
    )
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("query = input()\n", encoding="utf-8")

    report = audit.audit_directory(project, rules_path=_rules(tmp_path))
    data = report_to_dict(report)

    assert report.findings == (finding,)
    assert len(data["findings"]) == 1
    normalized = data["findings"][0]
    assert normalized["status"] == "detected"
    assert normalized["severity"] == "high"
    assert normalized["evidence"]["source"] == "semgrep"
    assert normalized["evidence"]["file_path"] == "src/app.py"
    assert normalized["evidence"]["fingerprint"].startswith("sha256:")


def test_report_exposes_check_coverage_per_detected_language(tmp_path: Path, monkeypatch) -> None:
    _stub_engines(monkeypatch)
    project = tmp_path / "project"
    project.mkdir()
    (project / "main.py").write_text("value = 1\n", encoding="utf-8")
    (project / "app.ts").write_text("const value: string = 'ok';\n", encoding="utf-8")
    (project / "app.js").write_text("const value = 'ok';\n", encoding="utf-8")
    rules = tmp_path / "rules.yml"
    rules.write_text(
        "rules:\n"
        "  - id: test.python.one\n"
        "    languages: [python]\n"
        "    message: test\n"
        "    severity: WARNING\n"
        "    pattern: eval($X)\n"
        "  - id: test.js.one\n"
        "    languages: [javascript, typescript]\n"
        "    message: test\n"
        "    severity: WARNING\n"
        "    pattern: eval($X)\n",
        encoding="utf-8",
    )

    report = audit_directory(project, rules_path=rules)
    payload = report_to_dict(report)
    coverage = payload["language_check_coverage"]
    assert payload["coverage"]["applicable_checks"] == 8
    assert "applicable_rules" not in payload["coverage"]
    assert coverage["python"]["applicable_checks"] == 1
    assert coverage["javascript"]["applicable_checks"] == 1
    assert coverage["typescript"]["applicable_checks"] == 1
    assert coverage["typescript"]["executed_checks"] == 1
    assert coverage["typescript"]["status"] == "configured_rules_executed"
    assert coverage["typescript"]["coverage_scope"] == "configured_semgrep_rule_pack_only"
    assert coverage["typescript"]["rule_count"] == 1
    assert coverage["typescript"]["checks"] == [
        {"rule_id": "test.js.one", "status": "executed"}
    ]



def test_manifest_without_lockfile_makes_audit_incomplete(tmp_path: Path, monkeypatch) -> None:
    _stub_engines(monkeypatch)
    project = tmp_path / "unlocked"
    project.mkdir()
    (project / "pyproject.toml").write_text(
        '[project]\nname = "sample"\nversion = "0.1.0"\ndependencies = []\n',
        encoding="utf-8",
    )
    (project / "main.py").write_text("print('ok')\n", encoding="utf-8")
    report = audit_directory(project, rules_path=_rules(tmp_path))
    assert report.score.score is None
    assert any("pyproject.toml" in item and "lockfile" in item for item in report.limitations)


def test_html_inline_script_makes_source_coverage_incomplete(tmp_path: Path, monkeypatch) -> None:
    _stub_engines(monkeypatch)
    project = tmp_path / "html-app"
    project.mkdir()
    (project / "main.py").write_text("print('ok')\n", encoding="utf-8")
    (project / "index.html").write_text(
        '<html><script>const token = "x";</script></html>', encoding="utf-8"
    )
    report = audit_directory(project, rules_path=_rules(tmp_path))
    assert report.score.score is None
    assert any("index.html" in item and "inline JavaScript" in item for item in report.limitations)


def test_nested_manifest_accepts_ancestor_lockfile(tmp_path: Path, monkeypatch) -> None:
    _stub_engines(monkeypatch)
    project = tmp_path / "monorepo"
    nested = project / "packages" / "app"
    nested.mkdir(parents=True)
    (nested / "package.json").write_text('{"name":"app"}', encoding="utf-8")
    (project / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")
    (nested / "app.js").write_text("const x = 1;", encoding="utf-8")
    report = audit_directory(project, rules_path=_rules(tmp_path))
    assert not any("package.json" in item and "lockfile" in item for item in report.limitations)


def test_test_findings_are_kept_out_of_score_but_remain_in_report(
    tmp_path: Path, monkeypatch
) -> None:
    test_finding = Finding(
        finding_id="test-secret",
        title="Secret in test fixture",
        severity=Severity.CRITICAL,
        status=FindingStatus.CONFIRMED,
        evidence=Evidence(
            source="gitleaks",
            rule_id="generic.secret",
            scanner_version="1",
            commit_sha="a" * 40,
            evidence_hash="sha256:" + "e" * 64,
            file_path="tests/fixtures/credentials.py",
        ),
    )
    _stub_engines(monkeypatch)
    monkeypatch.setattr(
        audit, "run_gitleaks",
        lambda *a, **k: EngineResult("gitleaks", "1", "success", (test_finding,)),
    )
    project = tmp_path / "project"
    (project / "tests" / "fixtures").mkdir(parents=True)
    (project / "main.py").write_text("print('ok')\n", encoding="utf-8")
    report = audit_directory(project, rules_path=_rules(tmp_path))
    payload = report_to_dict(report)
    assert report.findings == (test_finding,)
    assert report.non_scored_findings == (test_finding,)
    assert payload["findings"][0]["finding_id"] == "test-secret"
    assert payload["non_scored_findings"][0]["finding_id"] == "test-secret"
    assert payload["non_scored_findings_count"] == 1
    assert report.score.score == 100


def test_benchmark_and_harness_findings_are_not_scored(tmp_path: Path, monkeypatch) -> None:
    from tests.test_audit import _stub_engines  # keep test setup consistent

    benchmark_finding = Finding(
        finding_id="benchmark-fixture",
        title="Intentionally vulnerable benchmark fixture",
        severity=Severity.HIGH,
        status=FindingStatus.DETECTED,
        description="Fixture-only signal.",
        evidence=Evidence(
            source="semgrep", rule_id="fixture.rule", scanner_version="1",
            commit_sha="a" * 40, evidence_hash="sha256:" + "d" * 64,
            file_path="benchmarks/fixtures/vulnerable.js",
        ),
    )
    harness_finding = Finding(
        finding_id="harness-demo",
        title="Harness demonstration signal",
        severity=Severity.HIGH,
        status=FindingStatus.DETECTED,
        description="In-memory demonstration.",
        evidence=Evidence(
            source="semgrep", rule_id="harness.rule", scanner_version="1",
            commit_sha="a" * 40, evidence_hash="sha256:" + "f" * 64,
            file_path="harness/cerbere_harness.py",
        ),
    )
    _stub_engines(monkeypatch)
    monkeypatch.setattr(
        audit, "run_semgrep",
        lambda *a, **k: EngineResult("semgrep", "1", "success", (benchmark_finding, harness_finding)),
    )
    project = tmp_path / "project"
    project.mkdir()
    (project / "main.py").write_text("print('ok')\\n", encoding="utf-8")
    report = audit.audit_directory(project, rules_path=_rules(tmp_path))
    assert {item.finding_id for item in report.non_scored_findings} == {
        "benchmark-fixture", "harness-demo"
    }
    assert report.score.score == 100


def test_domain_audit_reports_both_http_and_passive_zap_engines(monkeypatch) -> None:
    monkeypatch.setattr(
        audit, "scan_domain",
        lambda *a, **k: EngineResult("domain_surface", "builtin-1", "success", ()),
    )
    monkeypatch.setattr(
        audit, "run_zap_baseline",
        lambda *a, **k: EngineResult("owasp_zap", "2.17.1", "success", ()),
    )
    report = audit.audit_domain("https://acme.com")
    assert report.coverage.applicable_checks == 2
    assert report.coverage.executed_checks == 2
    assert [engine.engine for engine in report.engines] == ["domain_surface", "owasp_zap"]
    assert report.score.score_status == "ready"
