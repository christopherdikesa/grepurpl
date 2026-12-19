"""Authenticated read API for persisted Cerbere audits.

Authentication is supplied by the hosting application. The API trusts only an
injected dependency that resolves an authenticated actor; it never accepts an
actor identifier from query parameters or request bodies.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Protocol
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, status


class AuditStore(Protocol):
    """Storage operations required by the read API."""

    def get_report(self, audit_id: UUID, *, actor_id: str) -> dict[str, Any] | None: ...

    def list_findings(
        self, audit_id: UUID, *, actor_id: str
    ) -> list[dict[str, Any]] | None: ...


def _reject_anonymous_request() -> str:
    """Default-deny authentication dependency."""
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required",
        headers={"WWW-Authenticate": "Bearer"},
    )


def create_app(
    store: AuditStore,
    *,
    actor_dependency: Callable[..., str] = _reject_anonymous_request,
) -> FastAPI:
    """Create the API with an explicitly supplied authenticated-actor resolver.

    The host must provide authentication and return a stable, non-empty tenant
    or user identifier. No endpoint accepts actor_id from the client.
    """
    app = FastAPI(
        title="Cerbere API",
        version="0.1.0",
        description="Read-only API for evidence-backed security audit reports.",
    )

    def authenticated_actor(actor_id: str = Depends(actor_dependency)) -> str:
        owner = actor_id.strip()
        if not owner or len(owner) > 200:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authenticated identity",
            )
        return owner

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/v1/audits/{audit_id}")
    def get_audit(
        audit_id: UUID,
        actor_id: str = Depends(authenticated_actor),
    ) -> dict[str, Any]:
        report = store.get_report(audit_id, actor_id=actor_id)
        if report is None:
            raise HTTPException(status_code=404, detail="Audit not found")
        return report

    @app.get("/v1/audits/{audit_id}/findings")
    def get_findings(
        audit_id: UUID,
        actor_id: str = Depends(authenticated_actor),
    ) -> dict[str, Any]:
        findings = store.list_findings(audit_id, actor_id=actor_id)
        if findings is None:
            raise HTTPException(status_code=404, detail="Audit not found")
        return {"audit_id": str(audit_id), "findings": findings}

    return app
