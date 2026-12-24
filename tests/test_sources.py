import os
import stat
import zipfile
from pathlib import Path

import pytest

from cerbere_flow import sources
from cerbere_flow.sources import extract_zip_archive, snapshot_directory


def make_zip(path: Path, entries: dict[str, bytes], *, symlink: str | None = None) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as bundle:
        for name, data in entries.items():
            bundle.writestr(name, data)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            bundle.writestr(info, "/etc/passwd")
    return path


def test_extracts_files_and_records_archive_digest(tmp_path: Path) -> None:
    archive = make_zip(tmp_path / "app.zip", {"app/main.py": b"print(1)\n", "README.md": b"hi"})
    result = extract_zip_archive(archive, tmp_path / "out")
    assert result.files_written == 2
    assert (tmp_path / "out" / "app" / "main.py").read_bytes() == b"print(1)\n"
    assert result.commit_sha.startswith("sha256:")
    assert result.repository == "app.zip"


@pytest.mark.parametrize("name", ["../evil.py", "/abs/evil.py", "a/../../evil.py"])
def test_zip_slip_paths_are_rejected(tmp_path: Path, name: str) -> None:
    archive = make_zip(tmp_path / "bad.zip", {name: b"x"})
    with pytest.raises(ValueError):
        extract_zip_archive(archive, tmp_path / "out")
    assert not (tmp_path / "evil.py").exists()


def test_zip_backslash_paths_are_rejected(tmp_path: Path) -> None:
    # zipfile normalizes backslashes on Windows when writing an entry. Patch
    # the stored ZIP headers to represent an untrusted archive with a raw '\\'.
    archive = make_zip(tmp_path / "backslash.zip", {"a/b.py": b"x"})
    raw = archive.read_bytes().replace(b"a/b.py", b"a\\b.py")
    archive.write_bytes(raw)
    with pytest.raises(ValueError):
        extract_zip_archive(archive, tmp_path / "out")


def test_symlink_entries_are_skipped_and_reported(tmp_path: Path) -> None:
    archive = make_zip(tmp_path / "s.zip", {"ok.py": b"x=1"}, symlink="link")
    result = extract_zip_archive(archive, tmp_path / "out")
    assert result.skipped_files == ("link",)
    assert not (tmp_path / "out" / "link").exists()


def test_oversized_and_bomb_like_files_are_skipped(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(sources, "MAX_SINGLE_FILE_BYTES", 1_000)
    archive = make_zip(tmp_path / "big.zip", {"big.bin": b"0" * 5_000, "ok.py": b"x=1"})
    result = extract_zip_archive(archive, tmp_path / "out")
    assert result.skipped_files == ("big.bin",)
    assert result.files_written == 1


def test_total_size_limit_is_enforced_on_real_bytes(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(sources, "MAX_TOTAL_BYTES", 150)
    archive = make_zip(tmp_path / "t.zip", {"a.py": b"a" * 100, "b.py": b"b" * 100})
    result = extract_zip_archive(archive, tmp_path / "out")
    assert result.files_written == 1
    assert len(result.skipped_files) == 1


def test_entry_count_limit(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(sources, "MAX_ENTRIES", 2)
    archive = make_zip(tmp_path / "n.zip", {f"{i}.py": b"x" for i in range(3)})
    with pytest.raises(ValueError, match="entries"):
        extract_zip_archive(archive, tmp_path / "out")


def test_invalid_and_missing_archives(tmp_path: Path) -> None:
    (tmp_path / "x.zip").write_bytes(b"not a zip")
    with pytest.raises(ValueError, match="valid ZIP"):
        extract_zip_archive(tmp_path / "x.zip", tmp_path / "out")
    with pytest.raises(ValueError, match="does not exist"):
        extract_zip_archive(tmp_path / "missing.zip", tmp_path / "out")


def test_directory_snapshot_is_deterministic_and_skips_symlinks(tmp_path: Path) -> None:
    src = tmp_path / "proj"
    (src / "pkg").mkdir(parents=True)
    (src / "pkg" / "a.py").write_text("a=1", encoding="utf-8")
    (src / ".git").mkdir()
    (src / ".git" / "config").write_text("x", encoding="utf-8")
    try:
        (src / "link.py").symlink_to(src / "pkg" / "a.py")
    except (NotImplementedError, OSError) as exc:
        # Windows may require Developer Mode or elevated privileges for symlinks.
        pytest.skip(f"symlink creation is not permitted on this Windows host: {exc}")

    one = snapshot_directory(src, tmp_path / "w1")
    two = snapshot_directory(src, tmp_path / "w2")

    assert one.commit_sha == two.commit_sha
    assert one.files_written == 1
    assert one.skipped_files == ("link.py",)
    assert not (tmp_path / "w1" / ".git").exists()
    (src / "pkg" / "a.py").write_text("a=2", encoding="utf-8")
    assert snapshot_directory(src, tmp_path / "w3").commit_sha != one.commit_sha


def test_directory_snapshot_caps_actual_read_after_stat_race(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    target = source / "large.py"
    target.write_bytes(b"x" * 20)
    monkeypatch.setattr(sources, "MAX_SINGLE_FILE_BYTES", 10)
    real_stat = Path.stat

    def report_smaller(path: Path, *args, **kwargs):
        result = real_stat(path, *args, **kwargs)
        if path == target:
            values = list(result)
            values[6] = 1
            return os.stat_result(values)
        return result

    monkeypatch.setattr(Path, "stat", report_smaller)
    result = snapshot_directory(source, tmp_path / "snapshot")
    assert result.files_written == 0
    assert result.skipped_files == ("large.py",)
    assert not (tmp_path / "snapshot" / "large.py").exists()



def test_directory_snapshot_no_follow_open_closes_symlink_check_race(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if not hasattr(os, "O_NOFOLLOW"):
        pytest.skip("O_NOFOLLOW is not available on this platform")
    source = tmp_path / "source"
    source.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("secret = True\n", encoding="utf-8")
    link = source / "link.py"
    link.symlink_to(outside)
    monkeypatch.setattr(Path, "is_symlink", lambda _path: False)
    result = snapshot_directory(source, tmp_path / "snapshot")
    assert result.files_written == 0
    assert result.skipped_files == ("link.py",)
    assert not (tmp_path / "snapshot" / "link.py").exists()
