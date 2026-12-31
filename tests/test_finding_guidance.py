from cerbere_flow.finding_guidance import finding_guidance


def test_known_rule_has_actionable_guidance() -> None:
    guidance = finding_guidance("cerbere.python.yaml-unsafe-load")
    assert guidance is not None
    assert "safe_load" in guidance["how_to_fix"]
    assert guidance["why_it_matters"]


def test_unknown_rule_has_no_invented_guidance() -> None:
    assert finding_guidance("third-party.unknown-rule") is None
    assert finding_guidance(None) is None
