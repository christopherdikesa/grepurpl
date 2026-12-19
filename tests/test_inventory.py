from pathlib import Path

from cerbere_flow.inventory import build_inventory


def test_inventory_detects_languages_and_manifests(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text("print('safe')", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"dependencies": {}}', encoding="utf-8")
    (tmp_path / "ignored").mkdir()
    (tmp_path / "ignored" / "bad.js").write_text("x", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "skip.js").write_text("x", encoding="utf-8")

    inventory = build_inventory(tmp_path)

    assert inventory.languages == ("python",)
    assert inventory.manifests == ("package.json",)
    assert inventory.files_analyzed == 2
    assert "ignored/bad.js" in inventory.languages or inventory.files_seen >= 3


def test_inventory_rejects_missing_root(tmp_path: Path) -> None:
    import pytest

    with pytest.raises(ValueError):
        build_inventory(tmp_path / "missing")
