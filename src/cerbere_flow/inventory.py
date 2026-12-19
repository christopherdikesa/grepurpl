"""Bounded source inventory. This module reads files but never executes them."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

MAX_FILES = 20_000
MAX_FILE_BYTES = 2_000_000
MAX_TOTAL_BYTES = 100_000_000

LANGUAGE_BY_SUFFIX = {
    ".py": "python", ".pyi": "python", ".js": "javascript",
    ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".java": "java",
    ".go": "go", ".rs": "rust", ".rb": "ruby", ".php": "php",
    ".cs": "csharp", ".c": "c", ".h": "c", ".cpp": "cpp",
    ".cc": "cpp", ".hpp": "cpp", ".kt": "kotlin", ".swift": "swift",
    ".yaml": "yaml", ".yml": "yaml", ".json": "json", ".tf": "terraform",
    ".sh": "shell", ".sql": "sql",
}
MANIFEST_NAMES = {
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
    "requirements.txt", "pyproject.toml", "poetry.lock", "Pipfile.lock",
    "Cargo.toml", "Cargo.lock", "go.mod", "go.sum", "pom.xml",
    "build.gradle", "build.gradle.kts", "Gemfile", "Gemfile.lock",
    "composer.json", "composer.lock",
}
IGNORED_DIRS = {".git", "node_modules", ".venv", "venv", "vendor", "dist", "build"}


@dataclass(frozen=True, slots=True)
class Inventory:
    files_seen: int
    files_analyzed: int
    bytes_analyzed: int
    languages: tuple[str, ...]
    manifests: tuple[str, ...]
    skipped_files: tuple[str, ...]
    truncated: bool


def build_inventory(root: Path) -> Inventory:
    if not root.is_dir():
        raise ValueError("Repository root must be a directory")
    files_seen = files_analyzed = bytes_analyzed = 0
    languages: set[str] = set()
    manifests: list[str] = []
    skipped: list[str] = []
    truncated = False

    for path in sorted(root.rglob("*")):
        if any(part in IGNORED_DIRS for part in path.relative_to(root).parts):
            continue
        if path.is_symlink() or not path.is_file():
            continue
        files_seen += 1
        relative = path.relative_to(root).as_posix()
        if files_seen > MAX_FILES:
            skipped.append(relative)
            truncated = True
            break
        try:
            size = path.stat().st_size
        except OSError:
            skipped.append(relative)
            continue
        if size > MAX_FILE_BYTES or bytes_analyzed + size > MAX_TOTAL_BYTES:
            skipped.append(relative)
            truncated = True
            continue
        suffix = path.suffix.lower()
        language = LANGUAGE_BY_SUFFIX.get(suffix)
        if language:
            languages.add(language)
            files_analyzed += 1
            bytes_analyzed += size
        if path.name in MANIFEST_NAMES:
            manifests.append(relative)
            if not language:
                files_analyzed += 1
                bytes_analyzed += size
    return Inventory(
        files_seen=files_seen,
        files_analyzed=files_analyzed,
        bytes_analyzed=bytes_analyzed,
        languages=tuple(sorted(languages)),
        manifests=tuple(sorted(manifests)),
        skipped_files=tuple(skipped),
        truncated=truncated,
    )
