"""OIDC JWT authentication for the Cerbere HTTP API.

Tokens are verified against an HTTPS JWKS endpoint. Tenant identity is taken
only from a verified claim; client-supplied actor headers are never trusted.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Protocol

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWKClient, PyJWKClientError, PyJWTError
from jwt import decode as decode_jwt


_BEARER = HTTPBearer(auto_error=False)
_BEARER_DEPENDENCY = Depends(_BEARER)


class SigningKey(Protocol):
    key: Any


class JwksClient(Protocol):
    def get_signing_key_from_jwt(self, token: str) -> SigningKey: ...


def create_oidc_actor_dependency(
    *,
    issuer: str,
    audience: str,
    jwks_url: str,
    tenant_claim: str = "tenant_id",
    jwks_client: JwksClient | None = None,
) -> Callable[..., str]:
    """Build a dependency returning a tenant identifier from a verified token."""
    if not issuer.strip() or not audience.strip():
        raise ValueError("OIDC issuer and audience must be non-empty")
    if not tenant_claim.strip():
        raise ValueError("Tenant claim name must be non-empty")
    if not jwks_url.startswith("https://"):
        raise ValueError("OIDC JWKS URL must use HTTPS")

    key_client = jwks_client or PyJWKClient(jwks_url, timeout=5, cache_keys=True)

    def authenticated_actor(
        credentials: HTTPAuthorizationCredentials | None = _BEARER_DEPENDENCY,
    ) -> str:
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Bearer token required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        try:
            signing_key = key_client.get_signing_key_from_jwt(credentials.credentials)
            claims = decode_jwt(
                credentials.credentials,
                signing_key.key,
                algorithms=["RS256", "ES256"],
                audience=audience,
                issuer=issuer,
                options={"require": ["exp", "iat", "sub"]},
            )
        except (PyJWTError, PyJWKClientError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid access token",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

        tenant_id = claims.get(tenant_claim)
        if not isinstance(tenant_id, str):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Access token has no valid tenant identity",
                headers={"WWW-Authenticate": "Bearer"},
            )
        tenant_id = tenant_id.strip()
        if not tenant_id or len(tenant_id) > 200:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Access token has no valid tenant identity",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return tenant_id

    return authenticated_actor
