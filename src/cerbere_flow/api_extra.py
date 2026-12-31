"""Platform routes: anonymous public scans, schedules, diffs, agent inbox."""
# ruff: noqa: I001

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, HTTPException, Request, status
from pydantic import BaseModel, Field

from cerbere_flow.agents import agents_public, respond
from cerbere_flow.audit import ALL_ENGINES, KNOWN_ENGINES
from cerbere_flow.jobs import QuotaExceeded, RateLimited
from cerbere_flow.platform_store import hash_ip
from cerbere_flow.repository import parse_public_github_url


PUBLIC_ZIP_BYTES = 10_000_000


class PublicScan(BaseModel):
    repository_url: str = Field(max_length=2048)


class NewSchedule(BaseModel):
    repository_url: str = Field(max_length=2048)
    interval_hours: int = Field(ge=1, le=168)
    engines: list[str] | None = None


class SchedulePatch(BaseModel):
    enabled: bool | None = None
    interval_hours: int | None = Field(default=None, ge=1, le=168)


class InboxMessage(BaseModel):
    message: str = Field(min_length=1, max_length=2000)


def _repo(url: str) -> Any:
    try:
        return parse_public_github_url(url.strip().removesuffix(".git"))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def client_ip(
    request: Request, trust_proxy: bool, trusted_proxy_cidrs: Sequence[str] = ()
) -> str:
    peer = request.client.host if request.client else "unknown"
    if not trust_proxy or not trusted_proxy_cidrs or peer == "unknown":
        return peer
    try:
        peer_ip = ipaddress.ip_address(peer)
        networks = tuple(ipaddress.ip_network(value, strict=False) for value in trusted_proxy_cidrs)
    except ValueError:
        return peer
    if not any(peer_ip in network for network in networks):
        return peer

    # Walk X-Forwarded-For from the trusted edge inward. Never trust the
    # left-most value: clients can prepend arbitrary values before a proxy
    # appends the address it actually observed.
    forwarded = request.headers.get("x-forwarded-for", "")
    for raw in reversed(forwarded.split(",")):
        try:
            candidate = ipaddress.ip_address(raw.strip())
        except ValueError:
            continue
        if not any(candidate in network for network in networks):
            return str(candidate)
    return peer


def register_platform_routes(
    app: FastAPI,
    store: Any,
    authenticated_actor: Callable[..., str],
    *,
    ip_salt: str | None,
    trust_proxy: bool,
    trusted_proxy_cidrs: Sequence[str] = (),
    upload_dir: Path | None = None,
) -> None:
    @app.get("/v1/agents")
    def agents() -> dict[str, Any]:
        return {"agents": agents_public()}

    # -------- anonymous public scans (traction is recorded server-side, IPs are never stored)
    @app.post("/v1/public/scans", status_code=status.HTTP_202_ACCEPTED)
    def public_scan(body: PublicScan, request: Request) -> dict[str, str]:
        if not ip_salt:
            raise HTTPException(status_code=501, detail="Public scans are not enabled")
        repo = _repo(body.repository_url)
        try:
            scan_id = store.create_public_scan(
                ip_hash=hash_ip(client_ip(request, trust_proxy, trusted_proxy_cidrs), ip_salt),
                repository=repo.full_name,
                source_ref=f"https://github.com/{repo.full_name}",
            )
        except RateLimited as exc:
            raise HTTPException(
                status_code=429,
                detail="You're scanning fast! Try again a bit later, or sign in.",
                headers={"Retry-After": str(exc.retry_after)},
            ) from exc
        except QuotaExceeded as exc:
            raise HTTPException(
                status_code=503,
                detail="We're busy right now. Try again in a minute.",
                headers={"Retry-After": "60"},
            ) from exc
        return {"scan_id": str(scan_id), "status": "queued"}

    @app.get("/v1/public/scans/{scan_id}")
    def public_teaser(scan_id: UUID) -> dict[str, Any]:
        teaser = store.get_public_teaser(scan_id)
        if teaser is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        teaser["sign_in_to_unlock"] = "Sign in to see every finding, evidence and the fix plan."
        return teaser  # type: ignore[no-any-return]

    @app.post("/v1/public/scans/{scan_id}/claim")
    def claim(scan_id: UUID, actor_id: str = Depends(authenticated_actor)) -> dict[str, bool]:
        if not store.claim_public_scan(scan_id, actor_id=actor_id):
            raise HTTPException(status_code=404, detail="Scan not found or already claimed")
        return {"claimed": True}

    @app.post("/v1/public/scans/zip", status_code=status.HTTP_202_ACCEPTED)
    async def public_zip(request: Request) -> dict[str, str]:
        if not ip_salt or upload_dir is None:
            raise HTTPException(status_code=501, detail="Public ZIP scans are not enabled")
        data = bytearray()
        async for chunk in request.stream():
            data += chunk
            if len(data) > PUBLIC_ZIP_BYTES:
                raise HTTPException(status_code=413, detail="Sign in to upload more than 10 MB")
        if not data.startswith(b"PK\x03\x04"):
            raise HTTPException(status_code=422, detail="The uploaded file is not a ZIP archive")
        upload_dir.mkdir(parents=True, exist_ok=True)
        path = upload_dir / f"{uuid4().hex}.zip"
        path.write_bytes(data)
        try:
            scan_id = store.create_public_scan(
                ip_hash=hash_ip(client_ip(request, trust_proxy, trusted_proxy_cidrs), ip_salt),
                repository="upload.zip",
                source_ref="",
                upload_path=str(path),
            )
        except RateLimited as exc:
            path.unlink(missing_ok=True)
            raise HTTPException(status_code=429, detail="Scan limit reached") from exc
        except QuotaExceeded as exc:
            path.unlink(missing_ok=True)
            raise HTTPException(status_code=503, detail="We're busy right now") from exc
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return {"scan_id": str(scan_id), "status": "queued"}

    # -------- schedules
    @app.post("/v1/schedules", status_code=201)
    def create_schedule(
        body: NewSchedule, actor_id: str = Depends(authenticated_actor)
    ) -> dict[str, str]:
        repo = _repo(body.repository_url)
        engines = tuple(body.engines or ALL_ENGINES)
        if set(engines) - set(KNOWN_ENGINES):
            raise HTTPException(status_code=422, detail="Unknown engine")
        try:
            schedule_id = store.create_schedule(
                actor_id=actor_id,
                repository=repo.full_name,
                source_ref=f"https://github.com/{repo.full_name}",
                interval_hours=body.interval_hours,
                engines=engines,
            )
        except QuotaExceeded as exc:
            raise HTTPException(status_code=429, detail="Too many schedules") from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"schedule_id": str(schedule_id)}

    @app.get("/v1/schedules")
    def list_schedules(actor_id: str = Depends(authenticated_actor)) -> dict[str, Any]:
        return {"schedules": store.list_schedules(actor_id=actor_id)}

    @app.patch("/v1/schedules/{schedule_id}")
    def patch_schedule(
        schedule_id: UUID, body: SchedulePatch, actor_id: str = Depends(authenticated_actor)
    ) -> dict[str, bool]:
        if not store.update_schedule(
            schedule_id,
            actor_id=actor_id,
            enabled=body.enabled,
            interval_hours=body.interval_hours,
        ):
            raise HTTPException(status_code=404, detail="Schedule not found")
        return {"updated": True}

    @app.delete("/v1/schedules/{schedule_id}")
    def delete_schedule(
        schedule_id: UUID, actor_id: str = Depends(authenticated_actor)
    ) -> dict[str, bool]:
        if not store.delete_schedule(schedule_id, actor_id=actor_id):
            raise HTTPException(status_code=404, detail="Schedule not found")
        return {"deleted": True}

    # -------- diff and inbox
    @app.get("/v1/audits/{audit_id}/diff")
    def diff(audit_id: UUID, actor_id: str = Depends(authenticated_actor)) -> dict[str, Any]:
        result = store.audit_diff(audit_id, actor_id=actor_id)
        if result is None:
            raise HTTPException(status_code=404, detail="Audit not found")
        return result  # type: ignore[no-any-return]

    @app.post("/v1/inbox", status_code=201)
    def send_message(
        body: InboxMessage, actor_id: str = Depends(authenticated_actor)
    ) -> dict[str, Any]:
        sent = store.add_message(actor_id=actor_id, sender="user", body=body.message)
        agent_key, text = respond(store, actor_id, body.message)
        reply = store.add_message(
            actor_id=actor_id, sender=agent_key, body=text, in_reply_to=UUID(sent["id"])
        )
        return {"message": sent, "reply": reply}

    @app.get("/v1/inbox")
    def inbox(actor_id: str = Depends(authenticated_actor)) -> dict[str, Any]:
        return {"messages": store.list_messages(actor_id=actor_id, limit=100)}
