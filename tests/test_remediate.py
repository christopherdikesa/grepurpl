from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

from cerbere_flow.remediate import build_pull_request_body, remediate_directory

RULES = Path("rules.yml")
# package -> {vulnerable pinned version: fixed versions}
VULNERABLE = {
    "requests": {"2.19.0": ["2.20.0"]},
    "pyyaml": {"5.3": []},
    "flask": {"1.0": ["2.0.1"]},
}


def fake_audit_factory(
    db: dict[str, dict[str, list[str]]] | None = None, *, status: str = "success"
):
    advisories = db or VULNERABLE

    def audit(directory: Path) -> dict[str, Any]:
        findings = []
        for line in (directory / "requirements.txt").read_text(encoding="utf-8").splitlines():
            match = re.match(r"^([A-Za-z0-9_.-]+)==(\S+)", line)
            if not match:
                continue
            package, version = match[1].lower(), match[2]
            if version in advisories.get(package, {}):
                findings.append(
                    {
                        "finding_id": f"{package}-{version}",
                        "severity": "high",
                        "package": package,
                        "installed_version": version,
                        "fixed_versions": advisories[package][version],
                        "evidence": {
                            "source": "trivy",
                            "file_path": "requirements.txt",
                            "fingerprint": f"fp-{package}",
                        },
                    }
                )
        return {
            "schema_version": 2,
            "rules_digest": "sha256:r",
            "score": {"score_status": "ready"},
            "engines": [
                {"engine": "trivy", "version": "1", "status": status, "findings": findings}
            ],
        }

    return audit


def run(tmp_path: Path, text: str, audit=None):  # type: ignore[no-untyped-def]
    source = tmp_path / "src"
    source.mkdir()
    (source / "requirements.txt").write_text(text, encoding="utf-8")
    outcome = remediate_directory(source, rules_path=RULES, audit_fn=audit or fake_audit_factory())
    return source, outcome


def test_verified_fix_is_ready_and_the_users_files_are_untouched(tmp_path: Path) -> None:
    original = "requests==2.19.0\nflask==1.0\n"
    source, outcome = run(tmp_path, original)
    assert outcome.ready_for_pr is True
    assert outcome.reasons_not_ready == ()
    assert outcome.comparison is not None
    assert outcome.comparison.effectiveness_percent == 100.0
    assert outcome.comparison.introduced_findings == 0
    assert {f.package for f in outcome.verified_fixes} == {"requests", "flask"}
    assert "+requests==2.20.0" in outcome.diff and "+flask==2.0.1" in outcome.diff
    assert (source / "requirements.txt").read_text(encoding="utf-8") == original  # never modified


def test_partially_fixable_projects_report_the_real_percentage(tmp_path: Path) -> None:
    _, outcome = run(tmp_path, "requests==2.19.0\npyyaml==5.3\n")
    assert outcome.ready_for_pr is True
    assert outcome.comparison is not None
    assert (outcome.comparison.baseline_findings, outcome.comparison.resolved_findings) == (2, 1)
    assert outcome.comparison.effectiveness_percent == 50.0
    assert [s.package for s in outcome.proposal.skipped] == ["pyyaml"]


def test_a_fix_the_reaudit_does_not_confirm_is_not_ready(tmp_path: Path) -> None:
    still_vulnerable = {"requests": {"2.19.0": ["2.20.0"], "2.20.0": ["2.31.0"]}}
    _, outcome = run(tmp_path, "requests==2.19.0\n", fake_audit_factory(still_vulnerable))
    assert outcome.ready_for_pr is False
    assert outcome.unverified_fixes and "Not verified" in " ".join(outcome.reasons_not_ready)


def test_a_fix_that_introduces_a_new_finding_is_not_ready(tmp_path: Path) -> None:
    db = {"requests": {"2.19.0": ["2.20.0"]}, "urllib3": {"1.0": []}}
    # the upgrade drags a vulnerable pin in: simulate by making 2.20.0 itself flagged under a new id
    db["requests"]["2.20.0"] = []  # still a finding, but a *different* package fingerprint below
    audit = fake_audit_factory(db)

    def audit_with_regression(directory: Path) -> dict[str, Any]:
        report = audit(directory)
        text = (directory / "requirements.txt").read_text(encoding="utf-8")
        if "requests==2.20.0" in text:
            report["engines"][0]["findings"] = [
                {
                    "finding_id": "new",
                    "severity": "high",
                    "package": "other",
                    "installed_version": "1",
                    "fixed_versions": [],
                    "evidence": {
                        "source": "trivy",
                        "file_path": "requirements.txt",
                        "fingerprint": "fp-new",
                    },
                }
            ]
        return report

    _, outcome = run(tmp_path, "requests==2.19.0\n", audit_with_regression)
    assert outcome.ready_for_pr is False
    assert any("introduced" in reason for reason in outcome.reasons_not_ready)


def test_an_engine_failure_after_the_fix_never_counts_as_a_fix(tmp_path: Path) -> None:
    good, bad = fake_audit_factory(), fake_audit_factory(status="timeout")
    calls = {"n": 0}

    def audit(directory: Path) -> dict[str, Any]:
        calls["n"] += 1
        return good(directory) if calls["n"] == 1 else bad(directory)

    _, outcome = run(tmp_path, "requests==2.19.0\n", audit)
    assert outcome.ready_for_pr is False
    assert outcome.comparison is not None and outcome.comparison.status == "not_comparable"


def test_no_available_fix_means_no_diff_and_not_ready(tmp_path: Path) -> None:
    _, outcome = run(tmp_path, "pyyaml==5.3\n")
    assert outcome.ready_for_pr is False and outcome.diff == ""
    assert "No automatic fix" in outcome.reasons_not_ready[0]


def test_pull_request_body_is_honest_about_its_limits(tmp_path: Path) -> None:
    _, outcome = run(tmp_path, "requests==2.19.0\nflask==1.0\npyyaml==5.3\n")
    body = build_pull_request_body(outcome)
    assert "`requests` | `2.19.0` | `2.20.0`" in body
    assert "major upgrade" in body  # flask 1 -> 2
    assert "test suite was **not** run" in body
    assert "not proof that the code is secure" in body
    assert "pyyaml" in body and "No fixed version" in body
    assert "draft" in body
    assert "2 of 3 baseline finding" in body


@pytest.mark.parametrize("text", ["", "# nothing\n"])
def test_empty_requirements_do_not_crash(tmp_path: Path, text: str) -> None:
    _, outcome = run(tmp_path, text)
    assert outcome.ready_for_pr is False
