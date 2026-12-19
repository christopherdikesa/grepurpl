import json
import zipfile
from pathlib import Path

import cerbere_flow.audit as audit
from cerbere_flow.audit import audit_directory, audit_zip_archive, report_to_dict
from cerbere_flow.cli import main
from cerbere_flow.engines import EngineResult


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


def _rules(tmp_path: Path) -> Path:
    rules = tmp_path / "rules.yml"
    rules.write_text("rules: []\n", encoding="utf-8")
    return rules


def test_zip_audit_report_is_json_serialisable_and_versioned(tmp_path: Path, monkeypatch) -> None:
    _stub_engines(monkeypatch)
    archive = tmp_path / "app.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("main.py", "print('ok')\n")
    report = audit_zip_archive(archive, rules_path=_rules(tmp_path))
    data = report_to_dict(report)
    json.dumps(data, default=str)
    assert data["schema_version"] == 1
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
