"""Durable PostgreSQL queue for asynchronous GitHub remediation jobs."""

from __future__ import annotations

import json
from typing import Any
from uuid import UUID, uuid4

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from cerbere_flow.jobs import QuotaExceeded
from cerbere_flow.storage import _owner

MAX_ACTIVE_REMEDIATION_JOBS = 3


class RemediationJobStore:
    def __init__(self, dsn: str) -> None:
        if not dsn.strip():
            raise ValueError("PostgreSQL DSN must not be empty")
        self._dsn = dsn

    def enqueue(self, *, audit_id: UUID, actor_id: str) -> dict[str, Any]:
        owner = _owner(actor_id)
        job_id = uuid4()
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            with connection.transaction():
                connection.execute(
                    "SELECT pg_advisory_xact_lock(hashtext(%s))",
                    (f"remediation:{owner}",),
                )
                existing = connection.execute(
                    """
                    SELECT id, status, created_at FROM remediation_jobs
                    WHERE audit_id = %s AND actor_id = %s
                    ORDER BY created_at DESC LIMIT 1
                    """,
                    (audit_id, owner),
                ).fetchone()
                row: dict[str, Any] | None
                if existing is not None and existing["status"] != "failed":
                    row = existing
                else:
                    active = connection.execute(
                        "SELECT count(*) AS n FROM remediation_jobs "
                        "WHERE actor_id = %s AND status IN ('queued', 'running')",
                        (owner,),
                    ).fetchone()
                    if active and int(active["n"]) >= MAX_ACTIVE_REMEDIATION_JOBS:
                        raise QuotaExceeded
                    row = connection.execute(
                        """
                        INSERT INTO remediation_jobs (id, audit_id, actor_id, status)
                        VALUES (%s, %s, %s, 'queued')
                        RETURNING id, status, created_at
                        """,
                        (job_id, audit_id, owner),
                    ).fetchone()
        assert row is not None
        return self._public(row)

    def get(self, job_id: UUID, *, actor_id: str) -> dict[str, Any] | None:
        owner = _owner(actor_id)
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            row = connection.execute(
                """
                SELECT id, audit_id, status, result, error, created_at, updated_at, finished_at
                FROM remediation_jobs WHERE id = %s AND actor_id = %s
                """,
                (job_id, owner),
            ).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["job_id"] = str(result.pop("id"))
        result["audit_id"] = str(result["audit_id"])
        for key in ("created_at", "updated_at", "finished_at"):
            if result.get(key) is not None:
                result[key] = result[key].isoformat()
        return result

    def claim_next(self) -> dict[str, Any] | None:
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            with connection.transaction():
                row = connection.execute(
                    """
                    UPDATE remediation_jobs
                    SET status = 'running', attempts = attempts + 1,
                        claimed_at = now(), updated_at = now(), error = NULL
                    WHERE id = (
                        SELECT id FROM remediation_jobs WHERE status = 'queued'
                        ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1
                    )
                    RETURNING id, audit_id, actor_id, attempts
                    """
                ).fetchone()
        return None if row is None else dict(row)

    def heartbeat(self, job_id: UUID) -> None:
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            connection.execute(
                """
                UPDATE remediation_jobs SET claimed_at = now(), updated_at = now()
                WHERE id = %s AND status = 'running'
                """,
                (job_id,),
            )

    def complete(self, job_id: UUID, result: dict[str, Any]) -> None:
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            updated = connection.execute(
                """
                UPDATE remediation_jobs
                SET status = 'completed', result = %s, error = NULL,
                    updated_at = now(), finished_at = now()
                WHERE id = %s AND status = 'running'
                """,
                (Jsonb(result, dumps=lambda value: json.dumps(value, ensure_ascii=False)), job_id),
            )
            rowcount = updated.rowcount
        if rowcount != 1:
            raise ValueError("Remediation job is not running")

    def fail(self, job_id: UUID, error: str) -> None:
        message = error.strip()[:500] or "Remediation failed"
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            connection.execute(
                """
                UPDATE remediation_jobs SET status = 'failed', error = %s,
                    result = NULL, updated_at = now(), finished_at = now()
                WHERE id = %s AND status = 'running'
                """,
                (message, job_id),
            )

    def recover_stale(
        self, *, older_than_seconds: int = 1800, max_attempts: int = 3
    ) -> tuple[int, int]:
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            with connection.transaction():
                failed = connection.execute(
                    """
                    UPDATE remediation_jobs SET status = 'failed',
                        error = 'Remediation worker timed out repeatedly',
                        updated_at = now(), finished_at = now()
                    WHERE status = 'running' AND attempts >= %s
                      AND claimed_at < now() - make_interval(secs => %s)
                    """,
                    (max_attempts, older_than_seconds),
                ).rowcount
                queued = connection.execute(
                    """
                    UPDATE remediation_jobs SET status = 'queued', claimed_at = NULL,
                        updated_at = now()
                    WHERE status = 'running' AND attempts < %s
                      AND claimed_at < now() - make_interval(secs => %s)
                    """,
                    (max_attempts, older_than_seconds),
                ).rowcount
        return queued, failed

    @staticmethod
    def _public(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "job_id": str(row["id"]),
            "status": row["status"],
            "created_at": row["created_at"].isoformat(),
        }
