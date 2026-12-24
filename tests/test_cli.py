

def test_cerbere_fix_cli_exit_codes_and_patch_file(tmp_path, monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    import json

    import cerbere_flow.cli as cli
    from cerbere_flow.fixer import AppliedFix, FixProposal
    from cerbere_flow.remediate import RemediationOutcome

    fix = AppliedFix("requests", "requirements.txt", "2.19.0", "2.20.0", False, ("f",), ("fp",))
    ready = RemediationOutcome(True, (), FixProposal((), (fix,), ()), "DIFF", None, (fix,), ())
    blocked = RemediationOutcome(False, ("nope",), FixProposal((), (), ()), "", None, (), ())
    project = tmp_path / "p"
    project.mkdir()
    patch = tmp_path / "fix.patch"

    monkeypatch.setattr(cli, "remediate_directory", lambda *a, **k: ready)
    assert cli.fix_main(["--path", str(project), "--patch-out", str(patch)]) == 0
    assert patch.read_text(encoding="utf-8") == "DIFF"
    assert json.loads(capsys.readouterr().out)["verified"] == ["requests 2.19.0 -> 2.20.0"]

    monkeypatch.setattr(cli, "remediate_directory", lambda *a, **k: blocked)
    assert cli.fix_main(["--path", str(project)]) == 2

    monkeypatch.delenv("CERBERE_GITHUB_TOKEN", raising=False)
    assert cli.fix_main(["https://github.com/octo/demo", "--open-pr"]) == 1  # token missing
    assert cli.fix_main(["--path", str(project), "--open-pr"]) == 1  # PR needs a GitHub URL
