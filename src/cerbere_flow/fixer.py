"""Deterministic dependency remediation planner.

No AI and no network: given the findings of an audit report, it proposes minimal
version bumps for Python ``requirements*.txt`` exact pins, using the fixed
versions published by the vulnerability database.

It deliberately refuses everything it cannot change safely (lockfiles, version
ranges, hashed requirements, pins that drifted since the audit) and says why.
Changes are returned as data; nothing is written unless ``apply_changes`` is called
on an isolated copy.
"""

from __future__ import annotations

import difflib
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from packaging.version import InvalidVersion, Version

_PIN = re.compile(
    r"^(?P<indent>\s*)(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<extras>\[[^\]]*\])?"
    r"(?P<sp1>\s*)==(?P<sp2>\s*)(?P<version>[^\s;#\\]+)(?P<rest>.*)$"
)
_LOCKFILE_HINT = (
    "Automatic fixing supports only requirements*.txt exact pins. Upgrade the package with "
    "your package manager and regenerate the lockfile."
)


@dataclass(frozen=True, slots=True)
class FileChange:
    path: str
    old_text: str
    new_text: str


@dataclass(frozen=True, slots=True)
class AppliedFix:
    package: str
    file: str
    from_version: str
    to_version: str
    major_upgrade: bool
    finding_ids: tuple[str, ...]
    fingerprints: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SkippedFix:
    package: str
    file: str
    reason: str
    finding_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class FixProposal:
    changes: tuple[FileChange, ...]
    applied: tuple[AppliedFix, ...]
    skipped: tuple[SkippedFix, ...]


def normalize_name(name: str) -> str:
    """PEP 503 normalisation."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _version(value: str | None) -> Version | None:
    if not value:
        return None
    try:
        return Version(value)
    except InvalidVersion:
        return None


def choose_fixed_version(installed: str | None, fixed_versions: Iterable[str]) -> str | None:
    """Smallest published fix, preferring the installed major version (fewer breaking changes)."""
    current = _version(installed)
    parsed = sorted(
        (v, raw)
        for raw in fixed_versions
        if (v := _version(raw)) is not None and (current is None or v > current)
    )
    if not parsed:
        return None
    if current is not None:
        same_major = [raw for v, raw in parsed if v.major == current.major]
        if same_major:
            return same_major[0]
    return parsed[0][1]


def _read_exact(path: Path) -> str:
    """Read text without newline translation so CRLF files stay CRLF."""
    with path.open(encoding="utf-8", newline="") as handle:
        return handle.read()


def _is_requirements_file(path: str) -> bool:
    name = Path(path).name.lower()
    return name.startswith("requirements") and name.endswith(".txt")


def _field(item: Mapping[str, Any], *keys: str) -> Any:
    value: Any = item
    for key in keys:
        value = value.get(key) if isinstance(value, Mapping) else None
    return value


def plan_dependency_fixes(findings: Iterable[Mapping[str, Any]], root: Path) -> FixProposal:
    """Plan upgrades for dependency findings (report-dict shape) found under ``root``."""
    groups: dict[tuple[str, str], list[Mapping[str, Any]]] = {}
    for item in findings:
        if _field(item, "evidence", "source") not in {"trivy", "osv"} or not item.get("package"):
            continue
        file = str(_field(item, "evidence", "file_path") or "")
        groups.setdefault((file, normalize_name(str(item["package"]))), []).append(item)

    texts: dict[str, str] = {}
    applied: list[AppliedFix] = []
    skipped: list[SkippedFix] = []

    for (file, package), items in sorted(groups.items()):
        ids = tuple(sorted(str(i["finding_id"]) for i in items))
        display = str(items[0]["package"])

        def skip(
            reason: str, *, _f: str = file, _p: str = display, _i: tuple[str, ...] = ids
        ) -> None:
            skipped.append(SkippedFix(_p, _f, reason, _i))

        if not _is_requirements_file(file):
            skip(_LOCKFILE_HINT)
            continue
        installed = next(
            (str(i["installed_version"]) for i in items if i.get("installed_version")), None
        )
        choices = [
            c
            for i in items
            if (
                c := choose_fixed_version(i.get("installed_version"), i.get("fixed_versions") or ())
            )
        ]
        if not choices:
            skip("No fixed version is published yet for this vulnerability.")
            continue
        target = max(choices, key=lambda raw: _version(raw) or Version("0"))

        if file not in texts:
            path = (root / file).resolve()
            if root.resolve() not in path.parents or not path.is_file():
                skip("The manifest file was not found in the source.")
                continue
            texts[file] = _read_exact(path)
        lines = texts[file].splitlines(keepends=True)

        replaced = 0
        problem: str | None = None
        for index, line in enumerate(lines):
            body = line.rstrip("\r\n")
            match = _PIN.match(body)
            if not match or normalize_name(match["name"]) != package:
                continue
            if "--hash" in body or body.rstrip().endswith("\\"):
                problem = "Requirement uses hashes; regenerate them with pip-compile."
                break
            if installed and _version(match["version"]) != _version(installed):
                problem = "The pinned version changed since the audit; re-run the audit."
                break
            ending = line[len(body) :]
            lines[index] = (
                f"{match['indent']}{match['name']}{match['extras'] or ''}{match['sp1']}=="
                f"{match['sp2']}{target}{match['rest']}{ending}"
            )
            replaced += 1
        if problem:
            skip(problem)
            continue
        if not replaced:
            skip("No exact '==' pin for this package; ranges are not rewritten automatically.")
            continue
        texts[file] = "".join(lines)
        current, new = _version(installed), _version(target)
        applied.append(
            AppliedFix(
                package=display,
                file=file,
                from_version=installed or "unknown",
                to_version=target,
                major_upgrade=bool(current and new and new.major != current.major),
                finding_ids=ids,
                fingerprints=tuple(
                    sorted(
                        str(f)
                        for i in items
                        if choose_fixed_version(
                            i.get("installed_version"), i.get("fixed_versions") or ()
                        )
                        and (f := _field(i, "evidence", "fingerprint"))
                    )
                ),
            )
        )

    changes: list[FileChange] = []
    for file, new_text in sorted(texts.items()):
        original = _read_exact(root / file)
        if new_text != original:
            changes.append(FileChange(path=file, old_text=original, new_text=new_text))
    return FixProposal(tuple(changes), tuple(applied), tuple(skipped))


def render_diff(changes: Iterable[FileChange]) -> str:
    """Unified diff, suitable for ``git apply``."""
    parts: list[str] = []
    for change in changes:
        parts.extend(
            difflib.unified_diff(
                change.old_text.splitlines(keepends=True),
                change.new_text.splitlines(keepends=True),
                fromfile=f"a/{change.path}",
                tofile=f"b/{change.path}",
            )
        )
    return "".join(parts)


def apply_changes(root: Path, changes: Iterable[FileChange]) -> None:
    """Write changes under ``root`` (use an isolated copy, never the user's tree)."""
    base = root.resolve()
    for change in changes:
        target = (root / change.path).resolve()
        if base not in target.parents:
            raise ValueError("Change path escapes the workspace")
        target.write_text(change.new_text, encoding="utf-8", newline="")
