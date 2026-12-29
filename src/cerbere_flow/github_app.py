"""GitHub App authentication and installation repository checks.

Private keys and installation tokens remain server-side and are never returned.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx
import jwt

API = "https://api.github.com"


@dataclass(frozen=True, slots=True)
class GitHubAppConfig:
    app_id: str
    private_key: str
    installation_id: int
    allowed_repositories: tuple[str, ...]

    @classmethod
    def from_env(cls, environ: dict[str, str]) -> GitHubAppConfig | None:
        app_id = environ.get("GITHUB_APP_ID", "").strip()
        private_key = environ.get("GITHUB_APP_PRIVATE_KEY", "").strip().replace("\\n", "\n")
        installation = environ.get("GITHUB_APP_INSTALLATION_ID", "").strip()
        allowed = tuple(
            sorted(
                {
                    item.strip().lower()
                    for item in environ.get("GITHUB_APP_ALLOWED_REPOSITORIES", "").split(",")
                    if item.strip()
                }
            )
        )
        if not any((app_id, private_key, installation, allowed)):
            return None
        if not app_id or not private_key or not installation:
            raise RuntimeError(
                "GitHub App requires GITHUB_APP_ID, GITHUB_APP_PRIVATE_KEY and "
                "GITHUB_APP_INSTALLATION_ID"
            )
        try:
            installation_id = int(installation)
        except ValueError as exc:
            raise RuntimeError("GITHUB_APP_INSTALLATION_ID must be an integer") from exc
        if installation_id <= 0:
            raise RuntimeError("GITHUB_APP_INSTALLATION_ID must be positive")
        if not allowed or any(value.count("/") != 1 for value in allowed):
            raise RuntimeError("GITHUB_APP_ALLOWED_REPOSITORIES must list owner/name repositories")
        return cls(
            app_id=app_id, private_key=private_key, installation_id=installation_id,
            allowed_repositories=allowed,
        )


def create_app_jwt(config: GitHubAppConfig, *, now: int | None = None) -> str:
    issued = int(time.time()) if now is None else now
    return jwt.encode(
        {"iat": issued - 60, "exp": issued + 540, "iss": config.app_id},
        config.private_key,
        algorithm="RS256",
    )


def _json(
    response: httpx.Response, action: str, *, expected: tuple[int, ...]
) -> dict[str, Any]:
    if response.status_code not in expected:
        raise RuntimeError(
            f"GitHub App authentication failed while {action} "
            f"(HTTP {response.status_code})"
        )
    payload = response.json()
    if not isinstance(payload, dict):
        raise RuntimeError(f"GitHub returned an invalid response while {action}")
    return payload


def check_installation_repository(
    config: GitHubAppConfig,
    repository: str,
    *,
    client: httpx.Client | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Exchange an App JWT for an installation token and verify repository access."""
    if repository.count("/") != 1:
        raise ValueError("Repository must use owner/name format")
    owner, name = repository.split("/", 1)
    if not owner or not name or any(part in (".", "..") for part in (owner, name)):
        raise ValueError("Repository must use owner/name format")

    own_client = client is None
    session = client or httpx.Client(
        timeout=httpx.Timeout(15.0, connect=5.0), follow_redirects=False
    )
    headers = {
        "Authorization": f"Bearer {create_app_jwt(config, now=now)}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    try:
        token_data = _json(
            session.post(
                f"{API}/app/installations/{config.installation_id}/access_tokens",
                headers=headers,
                json={"repositories": [name]},
            ),
            "exchanging the installation token",
            expected=(201,),
        )
        token = token_data.get("token")
        expires_at = token_data.get("expires_at")
        if not isinstance(token, str) or not token or not isinstance(expires_at, str):
            raise RuntimeError("GitHub returned an incomplete installation token response")

        repository_data = _json(
            session.get(
                f"{API}/repos/{quote(owner, safe='')}/{quote(name, safe='')}",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
            ),
            "checking repository access",
            expected=(200,),
        )
        full_name = repository_data.get("full_name")
        if not isinstance(full_name, str) or full_name.casefold() != repository.casefold():
            raise RuntimeError("GitHub returned a repository different from the requested one")
        # The installation-token response lists the App's granted permissions.
        # The repository response uses account-level keys such as admin/push/pull.
        permissions = token_data.get("permissions")
        permissions = permissions if isinstance(permissions, dict) else {}
        return {
            "repository": full_name,
            "private": bool(repository_data.get("private", False)),
            "default_branch": repository_data.get("default_branch"),
            "permissions": {
                "contents": permissions.get("contents"),
                "pull_requests": permissions.get("pull_requests"),
            },
            "token_expires_at": expires_at,
            "_installation_token": token,
        }
    except httpx.HTTPError as exc:
        raise RuntimeError(f"GitHub App request failed ({exc.__class__.__name__})") from exc
    finally:
        if own_client:
            session.close()


def public_check_result(result: dict[str, Any]) -> dict[str, Any]:
    """Strip the short-lived installation token before a response is serialized."""
    return {key: value for key, value in result.items() if not key.startswith("_")}
