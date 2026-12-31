"""Authenticated API for submitting audits and reading persisted results.

Authentication is supplied by the hosting application. The API trusts only an
injected dependency that resolves an authenticated actor; it never accepts an
actor identifier from query parameters or request bodies.

Submitting an audit only *queues* it: no source is fetched or analysed inside a
request. A separate worker (``worker.py``) does that work.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from cerbere_flow import __version__
from cerbere_flow.api_extra import register_platform_routes
from cerbere_flow.api_trust import register_trust_routes
from cerbere_flow.audit import ALL_ENGINES, KNOWN_ENGINES
from cerbere_flow.domain import normalize_domain_url
from cerbere_flow.finding_guidance import finding_guidance
from cerbere_flow.jobs import MAX_ACTIVE_JOBS_PER_ACTOR, PUBLIC_ACTOR, QuotaExceeded
from cerbere_flow.repository import parse_public_github_url

MAX_UPLOAD_BYTES = 50_000_000
_ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06")
_ZIP_CONTENT_TYPES = {"application/zip", "application/x-zip-compressed", "application/octet-stream"}


class AuditStore(Protocol):
    """Storage operations required by the API."""

    def get_claim(self, actor_id: str, kind: str, target: str) -> dict[str, Any] | None: ...

    def get_report(self, audit_id: UUID, *, actor_id: str) -> dict[str, Any] | None: ...

    def list_findings(self, audit_id: UUID, *, actor_id: str) -> list[dict[str, Any]] | None: ...

    def list_findings_page(
        self, *, actor_id: str, limit: int = 25, offset: int = 0,
        severity: str | None = None, lifecycle_status: str | None = None,
        query: str | None = None, include_test_demo: bool = True,
    ) -> dict[str, Any]: ...

    def set_finding_lifecycle(
        self, audit_id: UUID, finding_id: str, *, actor_id: str,
        lifecycle_status: str, ignore_reason: str | None = None,
    ) -> dict[str, Any] | None: ...

    def get_state(self, audit_id: UUID, *, actor_id: str) -> dict[str, Any] | None: ...

    def list_audits(
        self, *, actor_id: str, limit: int = 20, before: datetime | None = None
    ) -> list[dict[str, Any]]: ...

    def active_job_count(self, *, actor_id: str) -> int: ...

    def create_job(
        self,
        *,
        actor_id: str,
        source_kind: str,
        repository: str,
        source_ref: str | None = None,
        upload_path: str | None = None,
        engines: tuple[str, ...] = ...,
        max_active: int = ...,
    ) -> UUID: ...


class UpdateFindingLifecycle(BaseModel):
    status: str = Field(pattern="^(open|fixed|ignored)$")
    reason: str | None = Field(default=None, max_length=1000)


class SubmitRepository(BaseModel):
    repository_url: str = Field(max_length=2048)
    engines: list[str] | None = None


class SubmitDomain(BaseModel):
    domain_url: str = Field(min_length=1, max_length=2048)
    authorization_confirmed: bool = False


class SubmitComprehensive(BaseModel):
    repository_url: str = Field(min_length=1, max_length=2048)
    domain_url: str = Field(min_length=1, max_length=2048)
    authorization_confirmed: bool = False
    engines: list[str] | None = None


def _reject_anonymous_request() -> str:
    """Default-deny authentication dependency."""
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _engines(values: Sequence[str] | None) -> tuple[str, ...]:
    if not values:
        return ALL_ENGINES
    chosen = tuple(dict.fromkeys(v.strip().lower() for v in values if v.strip()))
    if not chosen or set(chosen) - set(KNOWN_ENGINES):
        raise HTTPException(
            status_code=422,
            detail=f"engines must be a non-empty subset of {list(KNOWN_ENGINES)}",
        )
    return chosen


def _too_many_audits() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail="Too many audits in progress; wait for one to finish",
        headers={"Retry-After": "60"},
    )


def create_app(
    store: AuditStore,
    *,
    actor_dependency: Callable[..., str] = _reject_anonymous_request,
    upload_dir: Path | None = None,
    max_upload_bytes: int = MAX_UPLOAD_BYTES,
    max_active_jobs: int = MAX_ACTIVE_JOBS_PER_ACTOR,
    cors_origins: Sequence[str] = (),
    public_ip_salt: str | None = None,
    trust_proxy: bool = False,
    trusted_proxy_cidrs: Sequence[str] = (),
) -> FastAPI:
    """Create the API with an explicitly supplied authenticated-actor resolver.

    The host must provide authentication and return a stable, non-empty tenant
    or user identifier. No endpoint accepts actor_id from the client.
    ZIP upload is disabled (501) unless ``upload_dir`` is configured.
    """
    if "*" in cors_origins:
        raise ValueError("Wildcard CORS origins are not allowed; list explicit origins")
    app = FastAPI(
        title="Cerbere API",
        version=__version__,
        description="Submit code audits and read evidence-backed security reports.",
    )
    if cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(cors_origins),
            allow_methods=["GET", "POST", "PATCH", "DELETE"],
            allow_headers=["Authorization", "Content-Type"],
            allow_credentials=False,
        )

    def authenticated_actor(actor_id: str = Depends(actor_dependency)) -> str:
        owner = actor_id.strip()
        if not owner or len(owner) > 200 or owner == PUBLIC_ACTOR:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authenticated identity",
            )
        return owner

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    def require_domain(actor_id: str, host: str) -> None:
        claim = store.get_claim(actor_id, "domain", host)
        if claim is None or claim.get("verified_at") is None:
            raise HTTPException(status_code=403, detail="Verify ownership of this domain first")

    # ------------------------------------------------------------ submissions

    @app.post("/v1/audits", status_code=status.HTTP_202_ACCEPTED)
    def submit_repository(
        body: SubmitRepository,
        response: Response,
        actor_id: str = Depends(authenticated_actor),
    ) -> dict[str, str]:
        try:
            repository = parse_public_github_url(body.repository_url)
        except ValueError as exc:
            raise HTTPException(
                status_code=422, detail=str(exc)
            ) from exc
        try:
            audit_id = store.create_job(
                actor_id=actor_id,
                source_kind="github",
                repository=repository.full_name,
                source_ref=f"https://github.com/{repository.full_name}",
                engines=_engines(body.engines),
                max_active=max_active_jobs,
            )
        except QuotaExceeded as exc:
            raise _too_many_audits() from exc
        response.headers["Location"] = f"/v1/audits/{audit_id}"
        return {"audit_id": str(audit_id), "status": "queued"}

    @app.post("/v1/domain-audits", status_code=status.HTTP_202_ACCEPTED)
    def submit_domain(
        body: SubmitDomain,
        response: Response,
        actor_id: str = Depends(authenticated_actor),
    ) -> dict[str, str]:
        if not body.authorization_confirmed:
            raise HTTPException(
                status_code=403,
                detail="Confirm that you own or are authorized to assess this domain",
            )
        try:
            origin, host = normalize_domain_url(body.domain_url)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        require_domain(actor_id, host)
        try:
            audit_id = store.create_job(
                actor_id=actor_id,
                source_kind="domain",
                repository=host,
                source_ref=origin,
                max_active=max_active_jobs,
            )
        except QuotaExceeded as exc:
            raise _too_many_audits() from exc
        response.headers["Location"] = f"/v1/audits/{audit_id}"
        return {"audit_id": str(audit_id), "status": "queued"}


    @app.post("/v1/comprehensive-audits", status_code=status.HTTP_202_ACCEPTED)
    def submit_comprehensive(
        body: SubmitComprehensive,
        response: Response,
        actor_id: str = Depends(authenticated_actor),
    ) -> dict[str, str]:
        if not body.authorization_confirmed:
            raise HTTPException(
                status_code=403,
                detail="Confirm that you own or are authorized to assess this domain",
            )
        try:
            repository = parse_public_github_url(body.repository_url)
            origin, host = normalize_domain_url(body.domain_url)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        require_domain(actor_id, host)
        try:
            audit_id = store.create_job(
                actor_id=actor_id,
                source_kind="github_domain",
                repository=repository.full_name,
                source_ref=json.dumps({
                    "repository_url": f"https://github.com/{repository.full_name}",
                    "domain_url": origin,
                }),
                engines=_engines(body.engines),
                max_active=max_active_jobs,
            )
        except QuotaExceeded as exc:
            raise _too_many_audits() from exc
        response.headers["Location"] = f"/v1/audits/{audit_id}"
        return {"audit_id": str(audit_id), "status": "queued"}


    @app.post("/v1/audits/zip", status_code=status.HTTP_202_ACCEPTED)
    async def submit_zip(
        request: Request,
        response: Response,
        name: str = Query("upload.zip", max_length=100),
        engines: str | None = Query(None, max_length=100),
        actor_id: str = Depends(authenticated_actor),
    ) -> dict[str, str]:
        """Upload a source ZIP as the raw request body (Content-Type: application/zip)."""
        if upload_dir is None:
            raise HTTPException(
                status_code=status.HTTP_501_NOT_IMPLEMENTED, detail="ZIP upload is not enabled"
            )
        content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
        if content_type not in _ZIP_CONTENT_TYPES:
            raise HTTPException(
                status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                detail="Send the archive as application/zip",
            )
        declared = request.headers.get("content-length")
        if declared is not None:
            if not declared.isdigit():
                raise HTTPException(status_code=400, detail="Invalid Content-Length")
            if int(declared) > max_upload_bytes:
                raise HTTPException(
                    status_code=413,
                    detail="Archive exceeds the maximum upload size",
                )
        chosen = _engines(engines.split(",") if engines else None)
        # Cheap early refusal so an over-quota client does not waste an upload.
        if store.active_job_count(actor_id=actor_id) >= max_active_jobs:
            raise _too_many_audits()

        upload_dir.mkdir(parents=True, exist_ok=True)
        path = upload_dir / f"{uuid4().hex}.zip"
        written = 0
        first = b""
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                async for chunk in request.stream():
                    if not first:
                        first = chunk[:4]
                    written += len(chunk)
                    if written > max_upload_bytes:
                        raise HTTPException(
                            status_code=413,
                            detail="Archive exceeds the maximum upload size",
                        )
                    handle.write(chunk)
            if written == 0 or not first.startswith(_ZIP_MAGIC):
                raise HTTPException(
                    status_code=422,
                    detail="The uploaded file is not a ZIP archive",
                )
            safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:100] or "upload.zip"
            audit_id = store.create_job(
                actor_id=actor_id,
                source_kind="zip",
                repository=safe_name,
                upload_path=str(path),
                engines=chosen,
                max_active=max_active_jobs,
            )
        except QuotaExceeded as exc:
            path.unlink(missing_ok=True)
            raise _too_many_audits() from exc
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        response.headers["Location"] = f"/v1/audits/{audit_id}"
        return {"audit_id": str(audit_id), "status": "queued"}

    # ------------------------------------------------------------------ reads

    @app.get("/v1/audits")
    def list_audits(
        limit: int = Query(20, ge=1, le=100),
        before: datetime | None = None,
        actor_id: str = Depends(authenticated_actor),
    ) -> dict[str, Any]:
        audits = store.list_audits(actor_id=actor_id, limit=limit, before=before)
        next_before = audits[-1]["created_at"] if len(audits) == limit else None
        return {"audits": audits, "next_before": next_before}

    @app.get("/v1/audits/{audit_id}", response_model=None)
    def get_audit(
        audit_id: UUID,
        actor_id: str = Depends(authenticated_actor),
    ) -> Any:
        report = store.get_report(audit_id, actor_id=actor_id)
        if report is not None:
            return report
        state = store.get_state(audit_id, actor_id=actor_id)
        if state is None:
            raise HTTPException(status_code=404, detail="Audit not found")
        if state["status"] in ("queued", "running"):
            return JSONResponse(state, status_code=status.HTTP_202_ACCEPTED)
        return state  # failed: includes the sanitised error

    @app.get("/v1/findings")
    def list_findings_page(
        limit: int = Query(25, ge=1, le=100),
        offset: int = Query(0, ge=0),
        severity: str | None = Query(None),
        status_filter: str | None = Query(None, alias="status"),
        q: str | None = Query(None, max_length=200),
        include_test_demo: bool = Query(True),
        actor_id: str = Depends(authenticated_actor),
    ) -> dict[str, Any]:
        try:
            result = store.list_findings_page(
                actor_id=actor_id, limit=limit, offset=offset,
                severity=severity.lower() if severity else None,
                lifecycle_status=status_filter.lower() if status_filter else None,
                query=q, include_test_demo=include_test_demo,
            )
            for finding in result.get("findings", []):
                evidence = finding.get("evidence")
                rule_id = evidence.get("rule_id") if isinstance(evidence, dict) else None
                guidance = finding_guidance(
                    rule_id,
                    package=finding.get("package"),
                    installed_version=finding.get("installed_version"),
                    fixed_versions=finding.get("fixed_versions"),
                )
                if guidance:
                    finding["guidance"] = guidance
            return result
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.patch("/v1/audits/{audit_id}/findings/{finding_id}/lifecycle")
    def update_finding_lifecycle(
        audit_id: UUID,
        finding_id: str,
        body: UpdateFindingLifecycle,
        actor_id: str = Depends(authenticated_actor),
    ) -> dict[str, Any]:
        reason = (body.reason or "").strip()
        if body.status == "ignored" and not reason:
            raise HTTPException(status_code=422, detail="A reason is required to ignore a finding")
        try:
            result = store.set_finding_lifecycle(
                audit_id, finding_id, actor_id=actor_id,
                lifecycle_status=body.status, ignore_reason=reason,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if result is None:
            raise HTTPException(status_code=404, detail="Finding not found")
        return result

    @app.get("/v1/audits/{audit_id}/findings")
    def get_findings(
        audit_id: UUID,
        actor_id: str = Depends(authenticated_actor),
    ) -> dict[str, Any]:
        findings = store.list_findings(audit_id, actor_id=actor_id)
        if findings is None:
            raise HTTPException(status_code=404, detail="Audit not found")
        return {"audit_id": str(audit_id), "findings": findings}

    register_trust_routes(app, store, authenticated_actor)
    register_platform_routes(
        app, store, authenticated_actor, ip_salt=public_ip_salt,
        trust_proxy=trust_proxy, trusted_proxy_cidrs=trusted_proxy_cidrs,
            upload_dir=upload_dir,
    )
    return app
