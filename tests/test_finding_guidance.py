from cerbere_flow.finding_guidance import finding_guidance


def test_known_rule_has_actionable_guidance() -> None:
    guidance = finding_guidance("cerbere.python.yaml-unsafe-load")
    assert guidance is not None
    assert "safe_load" in guidance["how_to_fix"]
    assert guidance["why_it_matters"]


def test_unknown_rule_has_no_invented_guidance() -> None:
    assert finding_guidance("third-party.unknown-rule") is None
    assert finding_guidance(None) is None


def test_dependency_guidance_uses_only_reported_fixed_versions() -> None:
    guidance = finding_guidance(
        None, package="requests", installed_version="2.31.0",
        fixed_versions=["2.32.4", "2.32.5"],
    )
    assert guidance is not None
    assert "requests" in guidance["why_it_matters"]
    assert "2.32.4, 2.32.5" in guidance["how_to_fix"]
