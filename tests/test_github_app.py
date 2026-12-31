from __future__ import annotations

import json
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from cerbere_flow.github_app import (
    GitHubAppConfig,
    check_installation_repository,
    create_app_jwt,
    get_installation,
    get_repository_installation,
    installation_is_active,
    installation_url,
    public_check_result,
)


def make_config() -> tuple[GitHubAppConfig, Any]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    config = GitHubAppConfig("12345", pem, "grepurpl")
    return config, key.public_key()


class GitHubAppTransport:
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.method == "POST" and request.url.path == (
            "/app/installations/198567243/access_tokens"
        ):
            return httpx.Response(
                201,
                json={
                    "token": "ghs-secret-installation-token",
                    "expires_at": "2026-12-28T10:00:00Z",
                    "permissions": {"contents": "write", "pull_requests": "write"},
                },
            )
        if request.method == "GET" and request.url.path == "/repos/christopherdikesa/grepurpl":
            assert request.headers["authorization"] == "Bearer ghs-secret-installation-token"
            return httpx.Response(
                200,
                json={
                    "full_name": "christopherdikesa/grepurpl",
                    "private": True,
                    "default_branch": "main",
                    "permissions": {"admin": False, "push": False, "pull": False},
                },
            )
        return httpx.Response(404, json={"message": "Not Found"})


class InstallationLookupTransport:
    def __init__(self, response: httpx.Response) -> None:
        self.response = response
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.response


def test_repository_installation_is_resolved_by_repository_owner() -> None:
    config, _ = make_config()
    transport = InstallationLookupTransport(
        httpx.Response(
            200,
            json={
                "id": 198567243,
                "app_id": 12345,
                "account": {"id": 77, "login": "ExampleOrg", "type": "Organization"},
            },
        )
    )
    with httpx.Client(transport=httpx.MockTransport(transport)) as client:
        result = get_repository_installation(
            config, "ExampleOrg/private-repo", client=client, now=1_800_000_000
        )
    assert result is not None
    assert result["id"] == 198567243
    assert transport.requests[0].url.path == "/repos/ExampleOrg/private-repo/installation"
    assert transport.requests[0].headers["authorization"].startswith("Bearer ")


def test_installation_status_detects_active_and_removed_installations() -> None:
    config, _ = make_config()
    active = InstallationLookupTransport(httpx.Response(
        200,
        json={"id": 198567243, "app_id": 12345, "account": {"login": "ExampleOrg"}},
    ))
    with httpx.Client(transport=httpx.MockTransport(active)) as client:
        assert installation_is_active(config, 198567243, client=client, now=1_800_000_000)
    removed = InstallationLookupTransport(httpx.Response(404, json={"message": "Not Found"}))
    with httpx.Client(transport=httpx.MockTransport(removed)) as client:
        assert not installation_is_active(config, 198567243, client=client, now=1_800_000_000)


def test_repository_without_installation_returns_none() -> None:
    config, _ = make_config()
    transport = InstallationLookupTransport(httpx.Response(404, json={"message": "Not Found"}))
    with httpx.Client(transport=httpx.MockTransport(transport)) as client:
        result = get_repository_installation(
            config, "ExampleOrg/private-repo", client=client, now=1_800_000_000
        )
    assert result is None


def test_callback_installation_must_belong_to_this_github_app() -> None:
    config, _ = make_config()
    transport = InstallationLookupTransport(
        httpx.Response(
            200,
            json={
                "id": 198567243,
                "app_id": 99999,
                "account": {"id": 77, "login": "ExampleOrg"},
            },
        )
    )
    with httpx.Client(transport=httpx.MockTransport(transport)) as client:
        with pytest.raises(RuntimeError, match="different GitHub App"):
            get_installation(config, 198567243, client=client, now=1_800_000_000)


def test_installation_url_carries_encoded_one_time_state() -> None:
    config, _ = make_config()
    assert installation_url(config, "opaque state/value").endswith(
        "/installations/new?state=opaque%20state%2Fvalue"
    )


def test_app_jwt_is_short_lived_and_uses_app_id() -> None:
    config, public_key = make_config()
    token = create_app_jwt(config, now=1_800_000_000)
    claims = jwt.decode(
        token,
        public_key,
        algorithms=["RS256"],
        options={"verify_exp": False, "verify_iat": False},
    )
    assert claims["iss"] == "12345"
    assert claims["iat"] == 1_799_999_940
    assert claims["exp"] == 1_800_000_540


def test_installation_token_checks_repo_and_is_never_public() -> None:
    config, _ = make_config()
    transport = GitHubAppTransport()
    with httpx.Client(transport=httpx.MockTransport(transport)) as client:
        result = check_installation_repository(
            config, "christopherdikesa/grepurpl", 198567243, client=client, now=1_800_000_000
        )
    assert result["repository"] == "christopherdikesa/grepurpl"
    assert result["permissions"] == {"contents": "write", "pull_requests": "write"}
    assert result["_installation_token"] == "ghs-secret-installation-token"
    public_result = public_check_result(result)
    assert "_installation_token" not in public_result
    assert "ghs-secret-installation-token" not in json.dumps(public_result)
    assert len(transport.requests) == 2
    assert transport.requests[0].headers["authorization"].startswith("Bearer ")
    assert transport.requests[1].headers["authorization"] == "Bearer ghs-secret-installation-token"


@pytest.mark.parametrize("repository", ["", "owner", "/repo", "owner/", "../repo"])
def test_invalid_repository_format_is_rejected(repository: str) -> None:
    config, _ = make_config()
    with pytest.raises(ValueError, match="owner/name"):
        check_installation_repository(config, repository, 198567243)


def test_missing_app_environment_is_disabled() -> None:
    assert GitHubAppConfig.from_env({}) is None


def test_environment_allows_installation_scoped_repository_access_without_static_allowlist(
) -> None:
    config = GitHubAppConfig.from_env({
        "GITHUB_APP_ID": "12345",
        "GITHUB_APP_PRIVATE_KEY": "not-a-key",
        "GITHUB_APP_SLUG": "grepurpl",
    })
    assert config is not None
    assert config.app_slug == "grepurpl"


def test_partial_app_environment_fails_closed() -> None:
    with pytest.raises(RuntimeError, match="requires"):
        GitHubAppConfig.from_env({"GITHUB_APP_ID": "12345"})
