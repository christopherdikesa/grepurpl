"""Bounded GitHub REST ingestion for public repositories."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import httpx

from cerbere_flow.repository import GitHubRepository

API = "https://api.github.com"
MAX_TREE_ENTRIES = 20_000
MAX_SOURCE_BYTES = 100_000_000
MAX_SINGLE_FILE_BYTES = 2_000_000


@dataclass(frozen=True, slots=True)
class RetrievedRepository:
    repository: str
    commit_sha: str
    default_branch: str
    files_written: int
    bytes_written: int
    skipped_files: tuple[str, ...]


def _safe_relative_path(raw: str) -> PurePosixPath:
    path = PurePosixPath(raw)
    if path.is_absolute() or not path.parts or any(part in ("", ".", "..") for part in path.parts):
        raise ValueError("Unsafe repository path")
    if "\\" in raw or "\x00" in raw:
        raise ValueError("Unsafe repository path")
    return path


def fetch_public_repository(
    repository: GitHubRepository,
    destination: Path,
    *,
    client: httpx.Client | None = None,
) -> RetrievedRepository:
    """Fetch a public repository snapshot via GitHub API without executing it."""
    own_client = client is None
    session = client or httpx.Client(
        timeout=httpx.Timeout(15.0, connect=5.0),
        follow_redirects=False,
        headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"},
    )
    try:
        metadata_response = session.get(f"{API}/repos/{repository.full_name}")
        metadata_response.raise_for_status()
        metadata = metadata_response.json()
        if metadata.get("private") is True or metadata.get("disabled") is True:
            raise ValueError("Repository is private or disabled")
        branch = metadata.get("default_branch")
        if not isinstance(branch, str) or not branch:
            raise ValueError("GitHub did not return a default branch")

        commit_response = session.get(f"{API}/repos/{repository.full_name}/commits/{branch}")
        commit_response.raise_for_status()
        commit_sha = commit_response.json().get("sha")
        if not isinstance(commit_sha, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", commit_sha):
            raise ValueError("GitHub returned an invalid commit SHA")

        tree_response = session.get(
            f"{API}/repos/{repository.full_name}/git/trees/{commit_sha}",
            params={"recursive": "1"},
        )
        tree_response.raise_for_status()
        tree = tree_response.json()
        entries = tree.get("tree")
        if not isinstance(entries, list) or len(entries) > MAX_TREE_ENTRIES:
            raise ValueError("Repository tree is missing or exceeds the entry limit")
        if tree.get("truncated") is True:
            raise ValueError("Repository tree was truncated; audit cannot claim full coverage")

        destination.mkdir(parents=True, exist_ok=True)
        root = destination.resolve()
        written = total = 0
        skipped: list[str] = []
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("type") != "blob":
                continue
            raw_path = entry.get("path")
            size = entry.get("size")
            if not isinstance(raw_path, str) or not isinstance(size, int):
                skipped.append(str(raw_path))
                continue
            if size < 0 or size > MAX_SINGLE_FILE_BYTES or total + size > MAX_SOURCE_BYTES:
                skipped.append(raw_path)
                continue
            relative = _safe_relative_path(raw_path)
            target = (root / Path(*relative.parts)).resolve()
            if root not in target.parents:
                raise ValueError("Repository path escapes destination")
            blob_sha = entry.get("sha")
            if not isinstance(blob_sha, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", blob_sha):
                skipped.append(raw_path)
                continue
            response = session.get(f"{API}/repos/{repository.full_name}/git/blobs/{blob_sha}")
            response.raise_for_status()
            blob = response.json()
            if blob.get("encoding") != "base64" or not isinstance(blob.get("content"), str):
                skipped.append(raw_path)
                continue
            try:
                data = base64.b64decode(blob["content"], validate=True)
            except (ValueError, binascii.Error):
                skipped.append(raw_path)
                continue
            if len(data) != size or len(data) > MAX_SINGLE_FILE_BYTES:
                skipped.append(raw_path)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            written += 1
            total += len(data)
        return RetrievedRepository(
            repository=repository.full_name,
            commit_sha=commit_sha.lower(),
            default_branch=branch,
            files_written=written,
            bytes_written=total,
            skipped_files=tuple(skipped),
        )
    finally:
        if own_client:
            session.close()
