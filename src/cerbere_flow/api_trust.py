"""Ownership verification and public audit badges."""
from __future__ import annotations

import html
import os
import secrets
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from pydantic import BaseModel, Field

from cerbere_flow import ownership
from cerbere_flow.audit import ALL_ENGINES
from cerbere_flow.provenance import create_provenance, sign_provenance

MAX_AGE = timedelta(days=30)
LIVE_TTL = 300.0
BLOCKING = {"critical", "high", "unknown"}
LABELS = {
    "clean": ("0 issue critique/élevée ouverte", "#2e7d32"),
    "open": ("issues ouvertes", "#c62828"),
    "incomplete": ("audit incomplet", "#757575"),
    "stale": ("périmé", "#b26a00"),
    "unverified": ("non vérifiable", "#757575"),
}


class Target(BaseModel):
    kind: str
    target: str = Field(min_length=1, max_length=2048)


def evaluate(row: dict[str, Any] | None, *, head: str | None, now: datetime) -> dict[str, Any]:
    """Derive public state from a completed audit. Never exposes finding details."""
    if row is None:
        return {"state": "incomplete"}
    report = row["report"]
    engines = {e.get("engine"): e.get("status") for e in report.get("engines", [])}
    open_count = sum(
        str(f.get("severity", "unknown")).lower() in BLOCKING
        for f in report.get("findings", [])
    )
    complete = bool(engines) and all(s == "success" for s in engines.values())
    previous = row.get("previous_report") or {}
    previous_blocking = sum(
        str(f.get("severity", "unknown")).lower() in BLOCKING
        for f in previous.get("findings", [])
    )
    rescan_confirmed = previous_blocking > 0 and open_count == 0
    if row["kind"] == "github":
        complete = complete and set(row["engines"] or ALL_ENGINES) >= set(ALL_ENGINES)
    finished: datetime = row["finished_at"]
    if now - finished > MAX_AGE or (head and head != report.get("commit_sha")):
        state = "stale"
    elif open_count:
        state = "open"
    elif not complete:
        state = "incomplete"
    elif row["kind"] == "github" and head is None:
        state = "unverified"
    else:
        state = "clean"
    return {
        "state": state,
        "audited_at": finished.date().isoformat(),
        "commit_sha": report.get("commit_sha") if row["kind"] == "github" else None,
        "engines": engines,
        "open_blocking": open_count,
        "total_findings": len(report.get("findings", [])),
        "rescan_confirmed": rescan_confirmed,
    }


def render_svg(data: dict[str, Any]) -> str:
    text, color = LABELS[data["state"]]
    if date := data.get("audited_at"):
        year, month, day = date.split("-")
        months = (\n            "janv.", "févr.", "mars", "avr.", "mai", "juin",\n            "juil.", "août", "sept.", "oct.", "nov.", "déc.",\n        )
        text += f" · {int(day)} {months[int(month) - 1]} {year}"
    left, right = 130, 8 + len(text) * 7
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{left + right}" height="20" role="img">'
        f"<title>Audité par grepurpl : {html.escape(text)}</title>"
        f'<rect width="{left}" height="20" fill="#333"/>'
        f'<rect x="{left}" width="{right}" height="20" fill="{color}"/>'
        '<g fill="#fff" font-family="Verdana,sans-serif" font-size="11">'
        '<text x="6" y="14">Audité par grepurpl</text>'
        f'<text x="{left + 6}" y="14">{html.escape(text)}</text></g></svg>'
    )


def register_trust_routes(
    app: FastAPI, store: Any, authenticated_actor: Callable[..., str]
) -> None:
    cache: dict[UUID, tuple[float, bool, str | None]] = {}

    def target_of(body: Target) -> str:
        try:
            return ownership.normalize_target(body.kind, body.target)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    @app.post("/v1/ownership", status_code=201)
    def challenge(body: Target, actor: str = Depends(authenticated_actor)) -> dict[str, str]:
        target = target_of(body)
        claim = store.save_claim(actor, body.kind, target, secrets.token_urlsafe(24))
        return ownership.instructions(body.kind, target, claim["token"])

    @app.post("/v1/ownership/verify")
    def verify(body: Target, actor: str = Depends(authenticated_actor)) -> dict[str, bool]:
        target = target_of(body)
        claim = store.get_claim(actor, body.kind, target)
        if claim is None or not ownership.check(body.kind, target, claim["token"]):
            raise HTTPException(409, "Verification record not found (DNS may take a while)")
        store.mark_verified(actor, body.kind, target)
        return {"verified": True}

    @app.post("/v1/badges", status_code=201)
    def publish(
        body: Target, request: Request, actor: str = Depends(authenticated_actor)
    ) -> dict[str, str]:
        target = target_of(body)
        claim = store.get_claim(actor, body.kind, target)
        if claim is None or claim.get("verified_at") is None or not ownership.check(
            body.kind, target, claim["token"]
        ):
            raise HTTPException(403, "Verify ownership first")
        badge_id = store.create_badge(actor, body.kind, target)
        page = f"{str(request.base_url).rstrip('/')}/v1/badges/{badge_id}"
        return {
            "badge_id": str(badge_id),
            "markdown": f"[![Audité par grepurpl]({page}.svg)]({page})",
        }

    @app.delete("/v1/badges/{badge_id}")
    def revoke(badge_id: UUID, actor: str = Depends(authenticated_actor)) -> dict[str, bool]:
        if not store.delete_badge(badge_id, actor):
            raise HTTPException(404, "Badge not found")
        cache.pop(badge_id, None)
        return {"deleted": True}

    def current(badge_id: UUID) -> dict[str, Any]:
        badge = store.get_badge(badge_id)
        if badge is None:
            raise HTTPException(404, "Badge not found")
        kind, target, actor = badge["kind"], badge["target"], badge["actor_id"]
        hit = cache.get(badge_id)
        if hit is None or time.monotonic() - hit[0] > LIVE_TTL:
            claim = store.get_claim(actor, kind, target)
            owned = bool(claim) and ownership.check(kind, target, claim["token"])
            head = ownership.head_sha(target) if kind == "github" else None
            hit = cache[badge_id] = (time.monotonic(), owned, head)
        row = store.latest_report(actor, kind, target)
        data = evaluate(row, head=hit[2], now=datetime.now(UTC))
        if not hit[1]:
            data = {"state": "unverified"}
        return {"badge_id": str(badge_id), "kind": kind, "target": target, **data}

    no_cache = {"Cache-Control": "no-cache, max-age=0"}

    @app.get("/v1/badges/public-key.pem")
    def public_key() -> Response:
        key_file = os.environ.get("GREPURPL_SIGNING_PUBLIC_KEY_FILE")
        if not key_file:
            raise HTTPException(404, "Public signing key is not configured")
        try:
            key = Path(key_file).read_bytes()
        except OSError as exc:
            raise HTTPException(503, "Public signing key is unavailable") from exc
        return Response(key, media_type="application/x-pem-file", headers=no_cache)

    @app.get("/v1/badges/{badge_id}.svg")
    def svg(badge_id: UUID) -> Response:
        return Response(
            render_svg(current(badge_id)), media_type="image/svg+xml", headers=no_cache
        )

    @app.get("/v1/badges/{badge_id}")
    def proof(badge_id: UUID, format: str = "html") -> Any:
        data = current(badge_id)
        if os.environ.get("GREPURPL_SIGNING_KEY_FILE"):
            data["public_key_url"] = "/v1/badges/public-key.pem"
            envelope = create_provenance(data)
            data = sign_provenance(
                envelope,
                Path(os.environ["GREPURPL_SIGNING_KEY_FILE"]).read_bytes(),
                key_id="badge",
            )
        if format == "json":
            return data
        rows = "".join(
            f"<dt>{html.escape(str(k))}</dt><dd>{html.escape(str(v))}</dd>"
            for k, v in data.items()
        )
        return Response(
            '<!doctype html><meta charset="utf-8"><title>Vérification grepurpl</title>'
            f"<h1>Audit grepurpl</h1><dl>{rows}</dl>"
            "<p>Résultat d’un audit à une date donnée, pas une garantie de sécurité.</p>",
            media_type="text/html",
            headers=no_cache,
        )
