import json
from pathlib import Path

import pytest

from cerbere_flow.benchmark import load_manifest, run_semgrep_benchmark


def test_manifest_rejects_duplicate_ids_and_escaping_paths(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "fixture.py").write_text("print('safe')", encoding="utf-8")
    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text(
        '{"id":"same","path":"fixture.py","rule_id":"rule.a","expected":false}\n'
        '{"id":"same","path":"fixture.py","rule_id":"rule.a","expected":false}\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Duplicate"):
        load_manifest(manifest, root)
    manifest.write_text(
        '{"id":"escape","path":"../outside.py","rule_id":"rule.a","expected":false}\n',
        encoding="utf-8",
    )
    with pytest.raises((ValueError, OSError)):
        load_manifest(manifest, root)


def test_benchmark_records_indeterminate_when_scanner_missing(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "safe.py").write_text("print('safe')", encoding="utf-8")
    rules = root / "rules.yml"
    rules.write_text("rules: []\n", encoding="utf-8")
    manifest = root / "manifest.jsonl"
    manifest.write_text(
        json.dumps({"id":"one","path":"safe.py","rule_id":"rule.a","expected":False}) + "\n",
        encoding="utf-8",
    )
    result = run_semgrep_benchmark(
        manifest=manifest, root=root, rules=rules, binary=str(root / "missing-semgrep")
    )
    assert result["indeterminate_count"] == 1
    assert result["cases"][0]["status"] == "indeterminate"
    assert result["rules"]["rule.a"]["metrics"] is None
