from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from cerbere_flow.fixer import (
    FileChange,
    apply_changes,
    choose_fixed_version,
    normalize_name,
    plan_dependency_fixes,
    render_diff,
)


def finding(
    package: str,
    installed: str,
    fixed: list[str],
    *,
    file: str = "requirements.txt",
    source: str = "trivy",
    fid: str | None = None,
) -> dict[str, Any]:
    return {
        "finding_id": fid or f"{package}-{installed}-{'-'.join(fixed)}",
        "package": package,
        "installed_version": installed,
        "fixed_versions": fixed,
        "evidence": {
            "source": source,
            "file_path": file,
            "fingerprint": f"fp-{package}-{installed}",
        },
    }


def project(tmp_path: Path, text: str, name: str = "requirements.txt") -> Path:
    (tmp_path / name).write_bytes(text.encode())
    return tmp_path


def test_choose_prefers_same_major_then_lowest() -> None:
    assert choose_fixed_version("2.19.0", ["2.20.0", "3.0.0", "2.21.0"]) == "2.20.0"
    assert choose_fixed_version("1.2.0", ["2.0.1"]) == "2.0.1"
    assert choose_fixed_version("1.2.0", ["1.2.0"]) is None  # not an upgrade
    assert choose_fixed_version("1.2.0", ["not-a-version"]) is None
    assert choose_fixed_version("1.2.0", []) is None
    assert choose_fixed_version(None, ["1.0", "2.0"]) == "1.0"


def test_name_normalisation_follows_pep_503() -> None:
    assert normalize_name("Flask_Cors") == normalize_name("flask-cors") == "flask-cors"


def test_bumps_an_exact_pin_and_preserves_everything_else(tmp_path: Path) -> None:
    text = (
        "# deps\r\n"
        "Django[argon2]==3.0.0 ; python_version >= '3.8'  # web\r\n"
        "requests-oauthlib==1.0.0\r\n"
        "requests==2.19.0\r\n"
    )
    root = project(tmp_path, text)
    proposal = plan_dependency_fixes(
        [finding("requests", "2.19.0", ["2.20.0"]), finding("Django", "3.0.0", ["3.0.7"])], root
    )
    (change,) = proposal.changes
    assert change.new_text == (
        "# deps\r\n"
        "Django[argon2]==3.0.7 ; python_version >= '3.8'  # web\r\n"
        "requests-oauthlib==1.0.0\r\n"  # similar name, untouched
        "requests==2.20.0\r\n"
    )
    assert {(f.package, f.to_version) for f in proposal.applied} == {
        ("requests", "2.20.0"),
        ("Django", "3.0.7"),
    }
    assert proposal.skipped == ()
    diff = render_diff(proposal.changes)
    assert "--- a/requirements.txt" in diff and "+requests==2.20.0" in diff


def test_major_upgrades_are_flagged(tmp_path: Path) -> None:
    root = project(tmp_path, "flask==1.0.0\n")
    proposal = plan_dependency_fixes([finding("flask", "1.0.0", ["2.0.1"])], root)
    assert proposal.applied[0].major_upgrade is True


def test_several_findings_for_one_package_use_the_highest_needed_fix(tmp_path: Path) -> None:
    root = project(tmp_path, "pillow==8.0.0\n")
    proposal = plan_dependency_fixes(
        [finding("pillow", "8.0.0", ["8.1.1"]), finding("pillow", "8.0.0", ["8.3.2"], fid="b")],
        root,
    )
    assert proposal.changes[0].new_text == "pillow==8.3.2\n"
    assert len(proposal.applied) == 1 and len(proposal.applied[0].finding_ids) == 2


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ("requests>=2.0\n", "exact '==' pin"),
        ("requests~=2.19\n", "exact '==' pin"),
        ("requests==2.19.0 --hash=sha256:abc\n", "hashes"),
        ("requests==2.19.0 \\\n    --hash=sha256:abc\n", "hashes"),
        ("requests==2.18.0\n", "changed since the audit"),
        ("other==1.0\n", "exact '==' pin"),
    ],
)
def test_unsafe_requirements_are_skipped_with_a_reason(
    tmp_path: Path, text: str, fragment: str
) -> None:
    root = project(tmp_path, text)
    proposal = plan_dependency_fixes([finding("requests", "2.19.0", ["2.20.0"])], root)
    assert proposal.changes == () and proposal.applied == ()
    assert fragment in proposal.skipped[0].reason


def test_unsupported_manifests_and_missing_fixes_are_explained(tmp_path: Path) -> None:
    root = project(tmp_path, "requests==2.19.0\n")
    (root / "package-lock.json").write_text("{}", encoding="utf-8")
    proposal = plan_dependency_fixes(
        [
            finding("lodash", "4.17.15", ["4.17.21"], file="package-lock.json"),
            finding("requests", "2.19.0", []),
            finding("ghost", "1.0", ["1.1"], file="missing/requirements.txt"),
            finding("evil", "1.0", ["1.1"], file="../outside/requirements.txt"),
            finding("x", "1", ["2"], source="semgrep"),  # not a dependency finding
        ],
        root,
    )
    assert proposal.changes == ()
    reasons = {s.package: s.reason for s in proposal.skipped}
    assert "lockfile" in reasons["lodash"]
    assert "No fixed version" in reasons["requests"]
    assert "not found" in reasons["ghost"] and "not found" in reasons["evil"]
    assert "x" not in reasons


def test_apply_changes_writes_and_refuses_path_escape(tmp_path: Path) -> None:
    root = project(tmp_path / "w", "a==1\n") if False else tmp_path
    (root / "requirements.txt").write_text("a==1\n", encoding="utf-8")
    apply_changes(root, [FileChange("requirements.txt", "a==1\n", "a==2\n")])
    assert (root / "requirements.txt").read_text(encoding="utf-8") == "a==2\n"
    with pytest.raises(ValueError, match="escapes"):
        apply_changes(root, [FileChange("../evil.txt", "", "x")])


def test_osv_findings_can_drive_safe_requirements_pin_updates(tmp_path: Path) -> None:
    root = project(tmp_path, "urllib3==1.25.0\n")
    osv_finding = finding(
        "urllib3", "1.25.0", ["1.26.18"], source="osv", fid="osv-urllib3",
    )
    proposal = plan_dependency_fixes([osv_finding], root)
    assert proposal.changes[0].new_text == "urllib3==1.26.18\n"
    assert proposal.applied[0].finding_ids == ("osv-urllib3",)
