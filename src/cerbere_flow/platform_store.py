"""PostgreSQL store for the platform features built on top of audit jobs:
anonymous public scans (with internal traction counters), scheduled scans,
audit-to-audit diffs and the agent inbox. Every user-facing read is actor-scoped."""

from __future__ import annotations

import hashlib
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import psycopg
from psycopg.rows import dict_row

from cerbere_flow.audit import ALL_ENGINES
from cerbere_flow.finding_guidance import finding_guidance
from cerbere_flow.jobs import PUBLIC_ACTOR, QuotaExceeded, RateLimited
from cerbere_flow.storage import PostgresAuditStore, _owner, _store_upload

MAX_SCHEDULES_PER_ACTOR = 5
SENDERS = ("user", "red", "blue", "green", "yellow")


def hash_ip(ip: str, salt: str, *, day: datetime | None = None) -> str:
    """Salted per-day hash: counts unique visitors per day without storing IPs."""
    stamp = (day or datetime.now(UTC)).strftime("%Y-%m-%d")
    return hashlib.sha256(f"{salt}|{stamp}|{ip}".encode()).hexdigest()[:32]


def _iso(row: dict[str, Any], *keys: str) -> dict[str, Any]:
    out = dict(row)
    for key in keys:
        if out.get(key) is not None:
            out[key] = out[key].isoformat()
    for key, value in list(out.items()):
        if isinstance(value, UUID):
            out[key] = str(value)
    return out


class PostgresPlatformStore(PostgresAuditStore):
    # ------------------------------------------------------------ public scans

    def create_public_scan(
        self,
        *,
        ip_hash: str,
        repository: str,
        source_ref: str,
        engines: tuple[str, ...] = ALL_ENGINES,
        per_hour: int = 3,
        per_day: int = 10,
        max_global_active: int = 25,
        upload_path: str | None = None,
    ) -> UUID:
        """Queue an anonymous scan after per-visitor and global limits (atomic)."""
        audit_id = uuid4()
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            with connection.transaction():
                # One global lock: the per-visitor limits AND the global cap stay exact under
                # concurrency (anonymous submissions are cheap inserts, serialising is fine).
                connection.execute("SELECT pg_advisory_xact_lock(hashtext('public-scans'))")
                counts = connection.execute(
                    """
                    SELECT count(*) FILTER (WHERE created_at > now() - interval '1 hour') AS h,
                           count(*) AS d,
                           extract(epoch FROM (min(created_at) FILTER (
                               WHERE created_at > now() - interval '1 hour') + interval '1 hour'
                               - now()))::int AS wait_hour
                    FROM public_scans
                    WHERE ip_hash = %s AND created_at > now() - interval '1 day'
                    """,
                    (ip_hash,),
                ).fetchone()
                if counts and int(counts["h"]) >= per_hour:
                    raise RateLimited(max(60, int(counts["wait_hour"] or 3600)))
                if counts and int(counts["d"]) >= per_day:
                    raise RateLimited(3600)
                active = connection.execute(
                    "SELECT count(*) AS n FROM audits "
                    "WHERE actor_id = %s AND status IN ('queued', 'running')",
                    (PUBLIC_ACTOR,),
                ).fetchone()
                if active and int(active["n"]) >= max_global_active:
                    raise QuotaExceeded
                connection.execute(
                    """
                    INSERT INTO audits (id, actor_id, repository, source_kind, status,
                                        source_ref, engines, upload_path)
                    VALUES (%s, %s, %s, %s, 'queued', %s, %s, %s)
                    """,
                    (audit_id, PUBLIC_ACTOR, repository, "zip" if upload_path else "github",
                     None if upload_path else source_ref, list(engines), upload_path),
                )
                connection.execute(
                    "INSERT INTO public_scans (audit_id, ip_hash, repository) VALUES (%s, %s, %s)",
                    (audit_id, ip_hash, repository),
                )
                if upload_path:
                    _store_upload(connection, audit_id, upload_path)
        if upload_path:
            Path(upload_path).unlink(missing_ok=True)  # the database now holds it
        return audit_id

    def get_public_teaser(self, audit_id: UUID) -> dict[str, Any] | None:
        """Non-sensitive summary: status and counts only; no titles, paths or code."""
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            row = connection.execute(
                """
                SELECT a.id, a.status, a.repository, a.error, a.created_at, a.finished_at,
                       a.report -> 'score' ->> 'score_status' AS score_status,
                       (SELECT coalesce(jsonb_agg(jsonb_build_object(
                                   'engine', e ->> 'engine',
                                   'status', e ->> 'status')), '[]'::jsonb)
                          FROM jsonb_array_elements(
                                   coalesce(a.report -> 'engines', '[]'::jsonb)) e) AS engines,
                       (ps.claimed_by IS NOT NULL) AS claimed
                FROM public_scans ps JOIN audits a ON a.id = ps.audit_id
                WHERE ps.audit_id = %s
                """,
                (audit_id,),
            ).fetchone()
            if row is None:
                return None
            severities = connection.execute(
                "SELECT severity, count(*) AS n FROM findings WHERE audit_id = %s GROUP BY 1",
                (audit_id,),
            ).fetchall()
            # Never preview secrets, code or line numbers to an anonymous visitor.
            samples = connection.execute(
                """
                SELECT severity, source, payload -> 'evidence' ->> 'rule_id' AS rule,
                       payload -> 'evidence' ->> 'file_path' AS file
                FROM findings WHERE audit_id = %s AND source <> 'gitleaks'
                ORDER BY array_position(
                    ARRAY['critical','high','medium','low','info','unknown'], severity), id
                LIMIT 3
                """,
                (audit_id,),
            ).fetchall()
        counts = {str(r["severity"]): int(r["n"]) for r in severities}
        teaser = _iso(row, "created_at", "finished_at")
        teaser["audit_id"] = teaser.pop("id")
        teaser["finding_counts"] = counts if row["status"] == "completed" else None
        teaser["finding_total"] = sum(counts.values()) if row["status"] == "completed" else None
        teaser["preview"] = [
            {**s, "guidance": finding_guidance(str(s["rule"]))} for s in samples
        ] if row["status"] == "completed" else []
        return teaser

    def claim_public_scan(self, audit_id: UUID, *, actor_id: str) -> bool:
        """Attach an anonymous scan to the account of the visitor who just signed in."""
        owner = _owner(actor_id)
        if owner == PUBLIC_ACTOR:
            raise ValueError("Invalid actor")
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            with connection.transaction():
                moved = connection.execute(
                    "UPDATE audits SET actor_id = %s WHERE id = %s AND actor_id = %s",
                    (owner, audit_id, PUBLIC_ACTOR),
                ).rowcount
                if moved != 1:
                    return False
                connection.execute(
                    "UPDATE public_scans SET claimed_by = %s WHERE audit_id = %s",
                    (owner, audit_id),
                )
        return True

    def traction_stats(self, *, days: int = 30) -> list[dict[str, Any]]:
        """Daily anonymous traction: scans, unique visitors (per day), sign-in conversions."""
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                SELECT date_trunc('day', created_at) AS day, count(*) AS scans,
                       count(DISTINCT ip_hash) AS visitors,
                       count(*) FILTER (WHERE claimed_by IS NOT NULL) AS claimed
                FROM public_scans WHERE created_at > now() - make_interval(days => %s)
                GROUP BY 1 ORDER BY 1 DESC
                """,
                (days,),
            ).fetchall()
        return [_iso(r, "day") for r in rows]

    # --------------------------------------------------------------- schedules

    def create_schedule(
        self,
        *,
        actor_id: str,
        repository: str,
        source_ref: str,
        interval_hours: int,
        engines: tuple[str, ...] = ALL_ENGINES,
        max_schedules: int = MAX_SCHEDULES_PER_ACTOR,
    ) -> UUID:
        owner = _owner(actor_id)
        if not 1 <= interval_hours <= 168:
            raise ValueError("interval_hours must be between 1 and 168")
        schedule_id = uuid4()
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            with connection.transaction():
                connection.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (owner,))
                row = connection.execute(
                    "SELECT count(*) AS n FROM schedules WHERE actor_id = %s", (owner,)
                ).fetchone()
                if row and int(row["n"]) >= max_schedules:
                    raise QuotaExceeded
                try:
                    connection.execute(
                        """
                        INSERT INTO schedules (id, actor_id, repository, source_ref,
                                               interval_hours, engines, next_run_at)
                        VALUES (%s, %s, %s, %s, %s, %s, now())
                        """,
                        (schedule_id, owner, repository, source_ref, interval_hours, list(engines)),
                    )
                except psycopg.errors.UniqueViolation as exc:
                    raise ValueError("This repository is already scheduled") from exc
        return schedule_id

    def list_schedules(self, *, actor_id: str) -> list[dict[str, Any]]:
        owner = _owner(actor_id)
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            rows = connection.execute(
                "SELECT id, repository, interval_hours, engines, enabled, next_run_at, "
                "last_audit_id, created_at FROM schedules WHERE actor_id = %s "
                "ORDER BY created_at",
                (owner,),
            ).fetchall()
        return [_iso(r, "next_run_at", "created_at") for r in rows]

    def update_schedule(
        self,
        schedule_id: UUID,
        *,
        actor_id: str,
        enabled: bool | None = None,
        interval_hours: int | None = None,
    ) -> bool:
        owner = _owner(actor_id)
        if interval_hours is not None and not 1 <= interval_hours <= 168:
            raise ValueError("interval_hours must be between 1 and 168")
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            return connection.execute(
                """
                UPDATE schedules SET enabled = COALESCE(%s, enabled),
                                     interval_hours = COALESCE(%s, interval_hours)
                WHERE id = %s AND actor_id = %s
                """,
                (enabled, interval_hours, schedule_id, owner),
            ).rowcount == 1

    def delete_schedule(self, schedule_id: UUID, *, actor_id: str) -> bool:
        owner = _owner(actor_id)
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            return connection.execute(
                "DELETE FROM schedules WHERE id = %s AND actor_id = %s", (schedule_id, owner)
            ).rowcount == 1

    def claim_due_schedules(self, *, limit: int = 20) -> list[dict[str, Any]]:
        """Return due schedules and advance their next run (at-most-once per tick)."""
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            with connection.transaction():
                rows = connection.execute(
                    """
                    UPDATE schedules
                    SET next_run_at = now() + make_interval(hours => interval_hours)
                    WHERE id IN (
                        SELECT id FROM schedules WHERE enabled AND next_run_at <= now()
                        ORDER BY next_run_at FOR UPDATE SKIP LOCKED LIMIT %s
                    )
                    RETURNING id, actor_id, repository, source_ref, engines
                    """,
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]

    def set_schedule_last_audit(self, schedule_id: UUID, audit_id: UUID) -> None:
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            connection.execute(
                "UPDATE schedules SET last_audit_id = %s WHERE id = %s", (audit_id, schedule_id)
            )

    # -------------------------------------------------------------------- diff

    def audit_diff(self, audit_id: UUID, *, actor_id: str) -> dict[str, Any] | None:
        """What changed since the previous completed audit of the same repository."""
        owner = _owner(actor_id)
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            current = connection.execute(
                "SELECT id, repository, created_at, report ->> 'rules_digest' AS digest "
                "FROM audits WHERE id = %s AND actor_id = %s AND status = 'completed'",
                (audit_id, owner),
            ).fetchone()
            if current is None:
                return None
            previous = connection.execute(
                """
                SELECT id, created_at, report ->> 'rules_digest' AS digest FROM audits
                WHERE actor_id = %s AND repository = %s AND status = 'completed'
                  AND created_at < %s ORDER BY created_at DESC LIMIT 1
                """,
                (owner, current["repository"], current["created_at"]),
            ).fetchone()
            if previous is None:
                return {"audit_id": str(audit_id), "previous_audit_id": None}

            def load(identifier: UUID) -> list[dict[str, Any]]:
                return [
                    r["payload"] for r in connection.execute(
                        "SELECT payload FROM findings WHERE audit_id = %s", (identifier,)
                    ).fetchall()
                ]

            now_items, before_items = load(current["id"]), load(previous["id"])
        def fp(finding: dict[str, Any]) -> Any:
            return (finding.get("evidence") or {}).get("fingerprint")

        def brief(finding: dict[str, Any]) -> dict[str, Any]:
            return {
                "title": finding.get("title"), "severity": finding.get("severity"),
                "file": (finding.get("evidence") or {}).get("file_path"),
            }

        now_count, before_count = Counter(map(fp, now_items)), Counter(map(fp, before_items))
        new_fps, gone_fps = now_count - before_count, before_count - now_count
        return {
            "audit_id": str(audit_id),
            "previous_audit_id": str(previous["id"]),
            "comparable": current["digest"] == previous["digest"],
            "new": [brief(f) for f in now_items if fp(f) in new_fps],
            "resolved": [brief(f) for f in before_items if fp(f) in gone_fps],
            "unchanged": sum((now_count & before_count).values()),
        }

    # ------------------------------------------------------------------- inbox

    def add_message(
        self, *, actor_id: str, sender: str, body: str, in_reply_to: UUID | None = None
    ) -> dict[str, Any]:
        owner = _owner(actor_id)
        if sender not in SENDERS:
            raise ValueError("Unknown sender")
        text = body.strip()
        if not 1 <= len(text) <= 4000:
            raise ValueError("Message must contain between 1 and 4000 characters")
        message_id = uuid4()
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            row = connection.execute(
                """
                INSERT INTO inbox_messages (id, actor_id, sender, in_reply_to, body)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id, sender, in_reply_to, body, created_at
                """,
                (message_id, owner, sender, in_reply_to, text),
            ).fetchone()
        assert row is not None
        return _iso(row, "created_at")

    def list_messages(self, *, actor_id: str, limit: int = 50) -> list[dict[str, Any]]:
        owner = _owner(actor_id)
        if not 1 <= limit <= 200:
            raise ValueError("limit must be between 1 and 200")
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            rows = connection.execute(
                "SELECT id, sender, in_reply_to, body, created_at FROM inbox_messages "
                "WHERE actor_id = %s ORDER BY created_at DESC LIMIT %s",
                (owner, limit),
            ).fetchall()
        return [_iso(r, "created_at") for r in rows]


    # ------------------------------------------------------ ownership + badges

    def _one(self, sql: str, params: tuple[Any, ...]) -> dict[str, Any] | None:
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            return connection.execute(sql, params).fetchone()

    def save_claim(self, actor_id: str, kind: str, target: str, token: str) -> dict[str, Any]:
        """Create a claim, retaining its token on repeated challenge requests."""
        row = self._one(
            "INSERT INTO ownership_claims (actor_id, kind, target, token) VALUES (%s,%s,%s,%s) "
            "ON CONFLICT (actor_id, kind, target) DO UPDATE SET target = EXCLUDED.target "
            "RETURNING token, verified_at",
            (actor_id, kind, target, token),
        )
        assert row is not None
        return row

    def get_claim(self, actor_id: str, kind: str, target: str) -> dict[str, Any] | None:
        return self._one(
            "SELECT token, verified_at FROM ownership_claims "
            "WHERE actor_id=%s AND kind=%s AND target=%s",
            (actor_id, kind, target),
        )

    def mark_verified(self, actor_id: str, kind: str, target: str) -> None:
        self._one(
            "UPDATE ownership_claims SET verified_at=now() "
            "WHERE actor_id=%s AND kind=%s AND target=%s RETURNING token",
            (actor_id, kind, target),
        )

    def create_badge(self, actor_id: str, kind: str, target: str) -> UUID:
        row = self._one(
            "INSERT INTO badges (actor_id, kind, target) VALUES (%s,%s,%s) "
            "ON CONFLICT (actor_id, kind, target) DO UPDATE SET target = EXCLUDED.target "
            "RETURNING id",
            (actor_id, kind, target),
        )
        assert row is not None
        return row["id"]  # type: ignore[no-any-return]

    def get_badge(self, badge_id: UUID) -> dict[str, Any] | None:
        return self._one(
            "SELECT actor_id, kind, target FROM badges WHERE id=%s", (badge_id,)
        )

    def delete_badge(self, badge_id: UUID, actor_id: str) -> bool:
        return self._one(
            "DELETE FROM badges WHERE id=%s AND actor_id=%s RETURNING id",
            (badge_id, actor_id),
        ) is not None

    def latest_report(self, actor_id: str, kind: str, target: str) -> dict[str, Any] | None:
        return self._one(
            "SELECT a.report, a.engines, a.finished_at, "
            "a.source_kind AS kind, "
            "(SELECT previous.report FROM audits previous "
            " WHERE previous.actor_id=a.actor_id "
            " AND previous.source_kind=a.source_kind "
            " AND lower(previous.repository)=lower(a.repository) "
            " AND previous.status='completed' "
            " AND previous.finished_at < a.finished_at "
            " ORDER BY previous.finished_at DESC LIMIT 1) AS previous_report "
            "FROM audits a "
            "WHERE a.actor_id=%s AND a.source_kind=%s "
            "AND lower(a.repository)=%s AND a.status='completed' "
            "ORDER BY a.finished_at DESC LIMIT 1",
            (actor_id, kind, target),
        )
