"""GitHub App authentication and dynamic installation resolution.

App JWTs and installation tokens remain server-side and are never returned.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx
import jwt

API = "https://api.github.com"
API_VERSION = "2022-11-28"


@dataclass(frozen=True, slots=True)
class GitHubAppConfig:
    app_id: str
    private_key: str
    app_slug: str
    # OAuth credentials of the same GitHub App: they prove which GitHub user is connecting.
    client_id: str = ""
    client_secret: str = ""

    @property
    def can_connect_users(self) -> bool:
        return bool(self.client_id and self.client_secret)

    @classmethod
    def from_env(cls, environ: dict[str, str]) -> GitHubAppConfig | None:
        app_id = environ.get("GITHUB_APP_ID", "").strip()
        private_key = environ.get("GITHUB_APP_PRIVATE_KEY", "").strip().replace("\\n", "\n")
        app_slug = environ.get("GITHUB_APP_SLUG", "").strip()
        if not any((app_id, private_key, app_slug)):
            return None
        if not app_id or not private_key or not app_slug:
            raise RuntimeError(
                "GitHub App requires GITHUB_APP_ID, GITHUB_APP_PRIVATE_KEY and GITHUB_APP_SLUG"
            )
        if not app_slug.replace("-", "").isalnum():
            raise RuntimeError("GITHUB_APP_SLUG must be a valid GitHub App slug")
        return cls(
            app_id=app_id,
            private_key=private_key,
            app_slug=app_slug,
            client_id=environ.get("GITHUB_APP_CLIENT_ID", "").strip(),
            client_secret=environ.get("GITHUB_APP_CLIENT_SECRET", "").strip(),
        )


def create_app_jwt(config: GitHubAppConfig, *, now: int | None = None) -> str:
    issued = int(time.time()) if now is None else now
    return jwt.encode(
        {"iat": issued - 60, "exp": issued + 540, "iss": config.app_id},
        config.private_key,
        algorithm="RS256",
    )


def _json(response: httpx.Response, action: str, *, expected: tuple[int, ...]) -> dict[str, Any]:
    if response.status_code not in expected:
        try:
            payload = response.json()
        except ValueError:
            payload = {}
        message = payload.get("message") if isinstance(payload, dict) else None
        errors = payload.get("errors") if isinstance(payload, dict) else None
        detail = f": {message}" if isinstance(message, str) else ""
        if errors:
            detail += f" ({errors})"
        raise RuntimeError(
            f"GitHub App request failed while {action} (HTTP {response.status_code}){detail}"
        )
    payload = response.json()
    if not isinstance(payload, dict):
        raise RuntimeError(f"GitHub returned an invalid response while {action}")
    return payload


def _headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": API_VERSION,
    }


def _client(client: httpx.Client | None) -> tuple[httpx.Client, bool]:
    if client is not None:
        return client, False
    return httpx.Client(timeout=httpx.Timeout(15.0, connect=5.0), follow_redirects=False), True


def _split_repository(repository: str) -> tuple[str, str]:
    if repository.count("/") != 1:
        raise ValueError("Repository must use owner/name format")
    owner, name = repository.split("/", 1)
    if not owner or not name or any(part in (".", "..") for part in (owner, name)):
        raise ValueError("Repository must use owner/name format")
    return owner, name


def get_repository_installation(
    config: GitHubAppConfig,
    repository: str,
    *,
    client: httpx.Client | None = None,
    now: int | None = None,
) -> dict[str, Any] | None:
    """Resolve the installation that has access to this exact repository."""
    owner, name = _split_repository(repository)
    session, own_client = _client(client)
    try:
        response = session.get(
            f"{API}/repos/{quote(owner, safe='')}/{quote(name, safe='')}/installation",
            headers=_headers(create_app_jwt(config, now=now)),
        )
        if response.status_code == 404:
            return None
        installation = _json(response, "resolving the repository installation", expected=(200,))
        if str(installation.get("app_id")) != config.app_id:
            raise RuntimeError("The repository installation belongs to a different GitHub App")
        account = installation.get("account")
        if not isinstance(account, dict) or not isinstance(account.get("login"), str):
            raise RuntimeError("GitHub returned an installation without a valid account")
        return installation
    except httpx.HTTPError as exc:
        raise RuntimeError(f"GitHub App request failed ({exc.__class__.__name__})") from exc
    finally:
        if own_client:
            session.close()


def get_installation(
    config: GitHubAppConfig,
    installation_id: int,
    *,
    client: httpx.Client | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Validate an installation ID received from GitHub's setup callback."""
    if installation_id <= 0:
        raise ValueError("Installation ID must be positive")
    session, own_client = _client(client)
    try:
        response = session.get(
            f"{API}/app/installations/{installation_id}",
            headers=_headers(create_app_jwt(config, now=now)),
        )
        result = _json(response, "validating the installation callback", expected=(200,))
        if str(result.get("app_id")) != config.app_id:
            raise RuntimeError("The callback installation belongs to a different GitHub App")
        account = result.get("account")
        if not isinstance(account, dict) or not isinstance(account.get("login"), str):
            raise RuntimeError("GitHub returned an installation without a valid account")
        return result
    except httpx.HTTPError as exc:
        raise RuntimeError(f"GitHub App request failed ({exc.__class__.__name__})") from exc
    finally:
        if own_client:
            session.close()


def installation_is_active(
    config: GitHubAppConfig,
    installation_id: int,
    *,
    client: httpx.Client | None = None,
    now: int | None = None,
) -> bool:
    """Check whether this GitHub App installation still exists."""
    if installation_id <= 0:
        raise ValueError("Installation ID must be positive")
    session, own_client = _client(client)
    try:
        response = session.get(
            f"{API}/app/installations/{installation_id}",
            headers=_headers(create_app_jwt(config, now=now)),
        )
        if response.status_code == 404:
            return False
        result = _json(response, "checking the GitHub App installation", expected=(200,))
        if str(result.get("app_id")) != config.app_id:
            raise RuntimeError("The installation belongs to a different GitHub App")
        return True
    except httpx.HTTPError as exc:
        raise RuntimeError(f"GitHub App request failed ({exc.__class__.__name__})") from exc
    finally:
        if own_client:
            session.close()


def check_installation_repository(
    config: GitHubAppConfig,
    repository: str,
    installation_id: int,
    *,
    client: httpx.Client | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Mint a repo-scoped installation token and verify its permissions."""
    owner, name = _split_repository(repository)
    if installation_id <= 0:
        raise ValueError("Installation ID must be positive")
    session, own_client = _client(client)
    app_headers = _headers(create_app_jwt(config, now=now))
    try:
        token_data = _json(
            session.post(
                f"{API}/app/installations/{installation_id}/access_tokens",
                headers=app_headers,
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
                headers=_headers(token),
            ),
            "checking repository access",
            expected=(200,),
        )
        full_name = repository_data.get("full_name")
        if not isinstance(full_name, str) or full_name.casefold() != repository.casefold():
            raise RuntimeError("GitHub returned a repository different from the requested one")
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



def list_installation_repositories(
    config: GitHubAppConfig,
    installation_id: int,
    *,
    client: httpx.Client | None = None,
) -> list[dict[str, Any]]:
    """List repositories granted to one validated installation, without user OAuth."""
    if installation_id <= 0:
        raise ValueError("Installation ID must be positive")
    session, own_client = _client(client)
    try:
        token_data = _json(
            session.post(
                f"{API}/app/installations/{installation_id}/access_tokens",
                headers=_headers(create_app_jwt(config)),
            ),
            "creating an installation token",
            expected=(201,),
        )
        token = token_data.get("token")
        if not isinstance(token, str) or not token:
            raise RuntimeError("GitHub returned an incomplete installation token response")
        headers = _headers(token)
        repositories: list[dict[str, Any]] = []
        for page in range(1, 101):
            payload = _json(
                session.get(
                    f"{API}/installation/repositories",
                    headers=headers,
                    params={"per_page": 100, "page": page},
                ),
                "listing installation repositories",
                expected=(200,),
            )
            batch = payload.get("repositories") or []
            for item in batch:
                if not isinstance(item, dict) or not isinstance(item.get("full_name"), str):
                    continue
                permissions = item.get("permissions")
                permissions = permissions if isinstance(permissions, dict) else {}
                repositories.append({
                    "installation_id": installation_id,
                    "full_name": item["full_name"],
                    "private": bool(item.get("private")),
                    "default_branch": item.get("default_branch"),
                    "can_push": bool(permissions.get("push")),
                })
            if len(batch) < 100:
                break
        return repositories
    except httpx.HTTPError as exc:
        raise RuntimeError(f"GitHub App request failed ({exc.__class__.__name__})") from exc
    finally:
        if own_client:
            session.close()

def installation_url(config: GitHubAppConfig, state: str) -> str:
    """Build the GitHub App installation/configuration URL with a one-time state."""
    query_state = quote(state, safe="")
    return f"https://github.com/apps/{config.app_slug}/installations/new?state={query_state}"


def public_check_result(result: dict[str, Any]) -> dict[str, Any]:
    """Strip the short-lived installation token before a response is serialized."""
    return {key: value for key, value in result.items() if not key.startswith("_")}


def authorize_url(config: GitHubAppConfig, state: str) -> str:
    """URL where a GitHub user proves their identity to this App."""
    return (
        "https://github.com/login/oauth/authorize"
        f"?client_id={quote(config.client_id, safe='')}&state={quote(state, safe='')}"
    )


def list_user_repositories(
    config: GitHubAppConfig, code: str, *, client: httpx.Client | None = None
) -> list[dict[str, Any]]:
    """Exchange a one-time OAuth code and list what this GitHub user can really access.

    Only repositories that are both in an installation of this App and visible to the
    user are returned. The user token is used here and then discarded.
    """
    session, own_client = _client(client)
    try:
        exchanged = _json(
            session.post(
                "https://github.com/login/oauth/access_token",
                headers={"Accept": "application/json"},
                data={
                    "client_id": config.client_id,
                    "client_secret": config.client_secret,
                    "code": code,
                },
            ),
            "authorizing the GitHub user",
            expected=(200,),
        )
        token = exchanged.get("access_token")
        if not isinstance(token, str) or not token:
            raise RuntimeError("GitHub refused the authorization. Connect GitHub again.")
        headers = _headers(token)

        def pages(url: str, key: str, action: str) -> list[dict[str, Any]]:
            items: list[dict[str, Any]] = []
            for page in range(1, 11):
                payload = _json(
                    session.get(url, headers=headers, params={"per_page": 100, "page": page}),
                    action,
                    expected=(200,),
                )
                batch = payload.get(key) or []
                items.extend(batch)
                if len(batch) < 100:
                    break
            return items

        found: list[dict[str, Any]] = []
        installations = pages(f"{API}/user/installations", "installations", "listing installations")
        for installation in installations:
            installation_id = int(installation["id"])
            for repo in pages(
                f"{API}/user/installations/{installation_id}/repositories",
                "repositories",
                "listing repositories",
            ):
                found.append(
                    {
                        "installation_id": installation_id,
                        "full_name": str(repo["full_name"]),
                        "private": bool(repo.get("private")),
                        "default_branch": repo.get("default_branch"),
                        "can_push": bool((repo.get("permissions") or {}).get("push")),
                    }
                )
        return found
    except httpx.HTTPError as exc:
        raise RuntimeError(f"GitHub App request failed ({exc.__class__.__name__})") from exc
    finally:
        if own_client:
            session.close()


def read_only_token(
    config: GitHubAppConfig,
    repository: str,
    installation_id: int,
    *,
    client: httpx.Client | None = None,
) -> str:
    """Mint a token limited to reading the contents of one repository."""
    _, name = _split_repository(repository)
    session, own_client = _client(client)
    try:
        data = _json(
            session.post(
                f"{API}/app/installations/{installation_id}/access_tokens",
                headers=_headers(create_app_jwt(config)),
                json={"repositories": [name], "permissions": {"contents": "read"}},
            ),
            "exchanging the installation token",
            expected=(201,),
        )
        token = data.get("token")
        if not isinstance(token, str) or not token:
            raise RuntimeError("GitHub returned an incomplete installation token response")
        return token
    except httpx.HTTPError as exc:
        raise RuntimeError(f"GitHub App request failed ({exc.__class__.__name__})") from exc
    finally:
        if own_client:
            session.close()
