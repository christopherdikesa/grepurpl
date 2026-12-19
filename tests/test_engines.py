from pathlib import Path

from cerbere_flow.engines import run_semgrep


def test_missing_semgrep_is_reported_as_unavailable(tmp_path: Path, monkeypatch) -> None:
    import cerbere_flow.engines as engines

    def missing_binary(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(engines, "_run_json_command", missing_binary)
    (tmp_path / "rules.yml").write_text("rules: []", encoding="utf-8")
    result = run_semgrep(
        tmp_path, commit_sha="a" * 40, config_path=tmp_path / "rules.yml"
    )
    assert result.status == "unavailable"
    assert result.findings == ()
