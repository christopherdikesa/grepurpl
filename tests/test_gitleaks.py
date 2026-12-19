import json
import random
import shutil
import string
from dataclasses import asdict
from pathlib import Path

import pytest

import cerbere_flow.engines as engines
from cerbere_flow.engines import parse_gitleaks_payload, run_gitleaks

SHA = "a" * 40
SECRET = "ghp_" + "".join(random.Random(7).choices(string.ascii_letters + string.digits, k=36))


def _item(path: str, line: int = 1, start_col: int = 17, end_col: int = 56) -> dict[str, object]:
    return {
        "RuleID": "github-pat", "Description": "GitHub PAT", "File": path,
        "StartLine": line, "EndLine": line, "StartColumn": start_col, "EndColumn": end_col,
        "Match": SECRET, "Secret": SECRET, "Fingerprint": f"{path}:github-pat:{line}",
    }


def _line(secret: str = SECRET) -> str:
    return f'github_token = "{secret}"\n'


def test_secret_value_never_reaches_the_report(tmp_path: Path) -> None:
    (tmp_path / "cfg.py").write_text(_line(), encoding="utf-8")
    result = parse_gitleaks_payload(
        [_item(str(tmp_path / "cfg.py"))], root=tmp_path, commit_sha=SHA, scanner_version="8"
    )
    dumped = json.dumps([asdict(f) for f in result.findings], default=str)
    assert SECRET not in dumped
    assert SECRET[4:20] not in dumped
    finding = result.findings[0]
    assert finding.evidence.file_path == "cfg.py"
    assert finding.cwe_ids == ("CWE-798",)
    assert result.status == "success"


def test_fingerprint_survives_line_shifts_and_secret_rotation(tmp_path: Path) -> None:
    counter = iter(range(100))

    def fingerprint(source: str, line: int) -> str:
        root = tmp_path / f"r{next(counter)}"
        root.mkdir()
        (root / "cfg.py").write_text(source, encoding="utf-8")
        result = parse_gitleaks_payload(
            [_item(str(root / "cfg.py"), line)], root=root, commit_sha=SHA, scanner_version="8"
        )
        return result.findings[0].evidence.fingerprint or ""

    original = fingerprint(_line(), 1)
    assert fingerprint("import os\n\n" + _line(), 3) == original
    # A rotated but still hard-coded secret is still the same finding.
    other = "ghp_" + "Z" * 36
    assert fingerprint(_line(other), 1) == original
    # A different surrounding line is a different finding.
    assert fingerprint('other_name = "' + SECRET + '"\n', 1) != original


def test_exit_code_semantics(tmp_path: Path) -> None:
    clean = parse_gitleaks_payload([], root=tmp_path, commit_sha=SHA, scanner_version="8",
                                   exit_code=0)
    assert clean.status == "success"
    assert clean.findings == ()
    error = parse_gitleaks_payload([], root=tmp_path, commit_sha=SHA, scanner_version="8",
                                   exit_code=1)
    assert error.status == "partial_failure"


def test_missing_gitleaks_is_unavailable(tmp_path: Path, monkeypatch) -> None:
    def missing(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(engines, "_run_json_array_command", missing)
    result = run_gitleaks(tmp_path, commit_sha=SHA, scanner_version="8")
    assert result.status == "unavailable"


def test_invalid_output_is_an_error_not_a_clean_scan(tmp_path: Path, monkeypatch) -> None:
    def broken(*args, **kwargs):
        raise ValueError("Analyzer returned invalid JSON (exit 1): FTL boom")

    monkeypatch.setattr(engines, "_run_json_array_command", broken)
    result = run_gitleaks(tmp_path, commit_sha=SHA, scanner_version="8")
    assert result.status == "error"
    assert result.error and "boom" in result.error


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")
def test_real_gitleaks_detects_and_redacts(tmp_path: Path) -> None:
    (tmp_path / "cfg.py").write_text(_line(), encoding="utf-8")
    (tmp_path / "ok.py").write_text("x = 1\n", encoding="utf-8")
    result = run_gitleaks(tmp_path, commit_sha=SHA)
    assert result.status == "success"
    assert [f.evidence.rule_id for f in result.findings] == ["github-pat"]
    assert result.findings[0].evidence.file_path == "cfg.py"
    assert SECRET not in repr(result)


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")
def test_real_gitleaks_clean_tree(tmp_path: Path) -> None:
    (tmp_path / "ok.py").write_text("x = 1\n", encoding="utf-8")
    result = run_gitleaks(tmp_path, commit_sha=SHA)
    assert result.status == "success"
    assert result.findings == ()


def test_malformed_gitleaks_records_make_report_partial(tmp_path: Path) -> None:
    (tmp_path / "cfg.py").write_text(_line(), encoding="utf-8")
    result = parse_gitleaks_payload(
        [_item(str(tmp_path / "cfg.py")), {"RuleID": "missing-location"}],
        root=tmp_path,
        commit_sha=SHA,
        scanner_version="8",
    )
    assert result.status == "partial_failure"
    assert len(result.findings) == 1
    assert result.error and "malformed" in result.error
