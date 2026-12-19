"""Strict parsing and validation for public GitHub repository URLs."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")


@dataclass(frozen=True, slots=True)
class GitHubRepository:
    owner: str
    name: str

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"


def parse_public_github_url(value: str) -> GitHubRepository:
    """Accept only canonical public GitHub repository URLs, never arbitrary hosts."""
    if not value or value != value.strip() or len(value) > 2048:
        raise ValueError("Invalid repository URL")
    parsed = urlsplit(value)
    if parsed.scheme != "https" or parsed.hostname != "github.com":
        raise ValueError("Only https://github.com/OWNER/REPOSITORY URLs are supported")
    if parsed.username or parsed.password or parsed.port:
        raise ValueError("Credentials and custom ports are not allowed")
    if parsed.query or parsed.fragment:
        raise ValueError("Query strings and fragments are not allowed")
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) != 2:
        raise ValueError("Expected a GitHub owner and repository path")
    owner, name = parts
    if not _OWNER_RE.fullmatch(owner) or not _REPO_RE.fullmatch(name):
        raise ValueError("Invalid GitHub owner or repository name")
    if name.endswith(".git"):
        name = name[:-4]
    if not name:
        raise ValueError("Invalid repository name")
    return GitHubRepository(owner=owner, name=name)
