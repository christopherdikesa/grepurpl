"""Safe ingestion of non-GitHub sources: uploaded ZIP archives and local folders.

Archives and folders are untrusted input. Nothing is executed. Every entry is
checked before being written, and all limits are enforced on the *actual*
number of bytes read, not on sizes declared by the archive header.
"""

from __future__ import annotations

import hashlib
import os
import stat
import zipfile
from pathlib import Path

from cerbere_flow.github import RetrievedRepository, _safe_relative_path

MAX_ARCHIVE_FILE_BYTES = 50_000_000      # size of the uploaded .zip itself
MAX_ENTRIES = 20_000
MAX_SINGLE_FILE_BYTES = 2_000_000
MAX_TOTAL_BYTES = 100_000_000
MAX_COMPRESSION_RATIO = 200               # only checked for files > 1 MB
IGNORED_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}
_CHUNK = 64 * 1024


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def extract_zip_archive(archive: Path, destination: Path) -> RetrievedRepository:
    """Extract an uploaded ZIP into ``destination`` with zip-slip/bomb protection.

    Rejected outright (ValueError): corrupt archive, too many entries, or any path
    that is absolute, contains ``..``/backslashes/NUL, or escapes the destination.
    Skipped and reported: symlinks, encrypted entries, oversized files and
    suspicious compression ratios.
    """
    if not archive.is_file():
        raise ValueError(f"Archive does not exist: {archive}")
    if archive.stat().st_size > MAX_ARCHIVE_FILE_BYTES:
        raise ValueError("Archive exceeds the maximum upload size")
    digest = _file_sha256(archive)
    try:
        bundle = zipfile.ZipFile(archive)
    except zipfile.BadZipFile as exc:
        raise ValueError("File is not a valid ZIP archive") from exc

    with bundle:
        infos = bundle.infolist()
        if len(infos) > MAX_ENTRIES:
            raise ValueError("Archive exceeds the maximum number of entries")
        destination.mkdir(parents=True, exist_ok=True)
        root = destination.resolve()
        written = total = 0
        skipped: list[str] = []
        for info in infos:
            if info.is_dir():
                continue
            # Use the original ZIP member name: pathlib/zipfile may normalize
            # separators differently on Windows before validation.
            raw_name = getattr(info, "orig_filename", info.filename)
            relative = _safe_relative_path(raw_name)
            name = relative.as_posix()
            # Many zip tools store permission bits only (no file-type bits): that is
            # a regular file. Anything with an explicit non-regular type is skipped.
            file_type = stat.S_IFMT(info.external_attr >> 16)
            if file_type and file_type != stat.S_IFREG:
                skipped.append(name)
                continue
            if info.flag_bits & 0x1:  # encrypted
                skipped.append(name)
                continue
            if info.file_size > MAX_SINGLE_FILE_BYTES or total + info.file_size > MAX_TOTAL_BYTES:
                skipped.append(name)
                continue
            if (
                info.file_size > 1_000_000
                and info.file_size > MAX_COMPRESSION_RATIO * max(info.compress_size, 1)
            ):
                skipped.append(name)
                continue
            target = (root / Path(*relative.parts)).resolve()
            if root not in target.parents:
                raise ValueError("Archive path escapes destination")
            with bundle.open(info) as source:
                data = source.read(MAX_SINGLE_FILE_BYTES + 1)
            # Trust what was really decompressed, not what the header claimed.
            if len(data) > MAX_SINGLE_FILE_BYTES or total + len(data) > MAX_TOTAL_BYTES:
                skipped.append(name)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            written += 1
            total += len(data)
    return RetrievedRepository(
        repository=archive.name,
        commit_sha=f"sha256:{digest}",   # archive digest plays the role of the revision
        default_branch="(archive)",
        files_written=written,
        bytes_written=total,
        skipped_files=tuple(skipped),
    )


def snapshot_directory(source: Path, destination: Path) -> RetrievedRepository:
    """Copy a local folder into the isolated workspace (symlinks never followed).

    The revision id is a deterministic digest of all copied paths and contents.
    """
    if not source.is_dir():
        raise ValueError(f"Directory does not exist: {source}")
    base = source.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    root = destination.resolve()
    tree = hashlib.sha256()
    written = total = 0
    skipped: list[str] = []
    for path in sorted(base.rglob("*")):
        relative = path.relative_to(base)
        if any(part in IGNORED_DIRS for part in relative.parts):
            continue
        if path.is_symlink():
            skipped.append(relative.as_posix())
            continue
        if not path.is_file():
            continue
        name = relative.as_posix()
        try:
            size = path.stat().st_size
        except OSError:
            skipped.append(name)
            continue
        if (
            written >= MAX_ENTRIES
            or size > MAX_SINGLE_FILE_BYTES
            or total + size > MAX_TOTAL_BYTES
        ):
            skipped.append(name)
            continue
        # The file may grow or be replaced after stat(); cap the actual read.
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(path, flags)
            with os.fdopen(descriptor, "rb") as handle:
                if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                    skipped.append(name)
                    continue
                data = handle.read(MAX_SINGLE_FILE_BYTES + 1)
        except OSError:
            skipped.append(name)
            continue
        if len(data) > MAX_SINGLE_FILE_BYTES or total + len(data) > MAX_TOTAL_BYTES:
            skipped.append(name)
            continue
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        tree.update(f"{name}\0{hashlib.sha256(data).hexdigest()}\n".encode())
        written += 1
        total += len(data)
    return RetrievedRepository(
        repository=base.name,
        commit_sha=f"sha256:{tree.hexdigest()}",
        default_branch="(directory)",
        files_written=written,
        bytes_written=total,
        skipped_files=tuple(skipped),
    )
