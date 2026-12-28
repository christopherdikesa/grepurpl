"""Rule benchmark: every positive fixture must fire, every negative must stay silent.

Runs the real Semgrep binary with the checked-in local ruleset; skipped when
Semgrep is not installed.
"""

import os
import shutil
from pathlib import Path

import pytest

from cerbere_flow.engines import _run_json_command

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
RULES = ROOT / "rules" / "semgrep.yml"

pytestmark = pytest.mark.skipif(
    os.name == "nt" or shutil.which("semgrep") is None,
    reason="Semgrep CLI integration requires a supported POSIX runtime and installed binary",
)

POSITIVE = {
    "vulnerable_sql.py": {"sql-string-formatting"},
    "vulnerable_sql_variants.py": {"sql-string-formatting"},
    "vulnerable_misc.py": {"eval-exec", "pickle-loads", "yaml-unsafe-load",
                           "requests-verify-false"},
    "vulnerable_go.go": {"sql-string-concatenation", "shell-command-injection"},
    "vulnerable_java.java": {"sql-string-concatenation", "runtime-command-injection"},
    "vulnerable_php.php": {"sql-string-concatenation", "dynamic-eval"},
    "vulnerable_ruby.rb": {"dynamic-eval", "sql-string-concatenation"},
    "vulnerable_rust.rs": {"shell-command-injection"},
    "vulnerable_csharp.cs": {"sql-string-concatenation", "process-start-command-injection"},
}
NEGATIVE = ["safe_sql.py", "safe_misc.py"]


def _scan(name: str) -> tuple[set[str], int]:
    _, payload = _run_json_command(
        ["semgrep", "scan", "--json", "--config", str(RULES), "--metrics=off",
         "--disable-version-check", "--quiet", str(FIXTURES / name)],
        cwd=ROOT, timeout_seconds=120,
    )
    results = payload.get("results", [])
    return {r["check_id"].split(".")[-1] for r in results}, len(results)


@pytest.mark.parametrize("name,expected", POSITIVE.items())
def test_positive_fixtures_are_detected(name: str, expected: set[str]) -> None:
    rules, _ = _scan(name)
    assert rules == expected


@pytest.mark.parametrize("name", NEGATIVE)
def test_negative_fixtures_are_clean(name: str) -> None:
    assert _scan(name)[1] == 0
