from __future__ import annotations

from typing import Any
from uuid import UUID

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jwt import PyJWKClientError

from cerbere_flow.api import create_app
from cerbere_flow.auth import create_oidc_actor_dependency

AUDIT_ID = UUID("00000000-0000-0000-0000-000000000001")
ISSUER = "https://identity.example.test/"
AUDIENCE = "cerbere-api"


class FakeStore:
    def __init__(self) -> None:
        self.report: dict[str, Any] | None = {"repository": "owner/project"}
        self.findings: list[dict[str, Any]] | None = [{"finding_id": "f-1"}]
        self.actors: list[str] = []

    def get_report(self, audit_id: UUID, *, actor_id: str) -> dict[str, Any] | None:
        self.actors.append(actor_id)
        return self.report

    def list_findings(
        self, audit_id: UUID, *, actor_id: str
    ) -> list[dict[str, Any]] | None:
        self.actors.append(actor_id)
        return self.findings

    def get_state(self, audit_id: UUID, *, actor_id: str) -> dict[str, Any] | None:
        self.actors.append(actor_id)
        return None


class FakeSigningKey:
    def __init__(self, key: Any) -> None:
        self.key = key


class FakeJwksClient:
    def __init__(self, key: Any) -> None:
        self.key = key

    def get_signing_key_from_jwt(self, token: str) -> FakeSigningKey:
        if jwt.get_unverified_header(token).get("kid") != "test-key":
            raise PyJWKClientError("Unknown key id")
        return FakeSigningKey(self.key)


@pytest.fixture
def signing_keys() -> tuple[Any, Any]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


def make_token(private_key: Any, **overrides: Any) -> str:
    import time

    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": ISSUER, "aud": AUDIENCE, "sub": "user-123",
        "tenant_id": "team-42", "iat": now, "exp": now + 300,
    }
    claims.update(overrides)
    return jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": "test-key"})


def make_client(public_key: Any, token: str | None) -> tuple[TestClient, FakeStore]:
    store = FakeStore()
    dependency = create_oidc_actor_dependency(
        issuer=ISSUER, audience=AUDIENCE,
        jwks_url="https://identity.example.test/.well-known/jwks.json",
        jwks_client=FakeJwksClient(public_key),
    )
    client = TestClient(create_app(store, actor_dependency=dependency))
    if token is not None:
        client.headers["Authorization"] = f"Bearer {token}"
    return client, store


def test_health_is_public() -> None:
    client = TestClient(create_app(FakeStore()))
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_api_rejects_requests_without_authentication() -> None:
    assert TestClient(create_app(FakeStore())).get(f"/v1/audits/{AUDIT_ID}").status_code == 401


def test_oidc_token_scopes_audit_to_verified_tenant(signing_keys: tuple[Any, Any]) -> None:
    private_key, public_key = signing_keys
    client, store = make_client(public_key, make_token(private_key))
    response = client.get(f"/v1/audits/{AUDIT_ID}")
    assert response.status_code == 200
    assert response.json() == {"repository": "owner/project"}
    assert store.actors == ["team-42"]


def test_findings_use_verified_tenant(signing_keys: tuple[Any, Any]) -> None:
    private_key, public_key = signing_keys
    client, store = make_client(public_key, make_token(private_key))
    assert client.get(f"/v1/audits/{AUDIT_ID}/findings").status_code == 200
    assert store.actors == ["team-42"]


@pytest.mark.parametrize("claims", [
    {"iss": "https://attacker.test/"}, {"aud": "another-api"},
    {"tenant_id": ""}, {"tenant_id": 42},
])
def test_invalid_claims_are_rejected(
    signing_keys: tuple[Any, Any], claims: dict[str, Any]
) -> None:
    private_key, public_key = signing_keys
    client, _ = make_client(public_key, make_token(private_key, **claims))
    assert client.get(f"/v1/audits/{AUDIT_ID}").status_code == 401


def test_expired_token_is_rejected(signing_keys: tuple[Any, Any]) -> None:
    private_key, public_key = signing_keys
    client, _ = make_client(public_key, make_token(private_key, exp=1))
    assert client.get(f"/v1/audits/{AUDIT_ID}").status_code == 401


def test_token_without_tenant_claim_is_rejected(signing_keys: tuple[Any, Any]) -> None:
    private_key, public_key = signing_keys
    now_token = make_token(private_key)
    claims = jwt.decode(
        now_token,
        public_key,
        algorithms=["RS256"],
        audience=AUDIENCE,
        issuer=ISSUER,
    )
    claims.pop("tenant_id")
    token = jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": "test-key"})
    client, _ = make_client(public_key, token)
    assert client.get(f"/v1/audits/{AUDIT_ID}").status_code == 401


def test_jwks_failure_fails_closed(signing_keys: tuple[Any, Any]) -> None:
    private_key, _ = signing_keys
    class BrokenJwks:
        def get_signing_key_from_jwt(self, token: str) -> FakeSigningKey:
            raise PyJWKClientError("JWKS unavailable")
    store = FakeStore()
    dependency = create_oidc_actor_dependency(
        issuer=ISSUER, audience=AUDIENCE, jwks_url="https://identity.example.test/keys",
        jwks_client=BrokenJwks(),
    )
    client = TestClient(create_app(store, actor_dependency=dependency))
    client.headers["Authorization"] = f"Bearer {make_token(private_key)}"
    assert client.get(f"/v1/audits/{AUDIT_ID}").status_code == 401
    assert store.actors == []


def test_oidc_requires_https_jwks_url() -> None:
    with pytest.raises(ValueError, match="HTTPS"):
        create_oidc_actor_dependency(
            issuer=ISSUER, audience=AUDIENCE, jwks_url="http://identity.example.test/keys"
        )


def test_invalid_audit_id_is_rejected(signing_keys: tuple[Any, Any]) -> None:
    private_key, public_key = signing_keys
    client, _ = make_client(public_key, make_token(private_key))
    assert client.get("/v1/audits/not-a-uuid").status_code == 422