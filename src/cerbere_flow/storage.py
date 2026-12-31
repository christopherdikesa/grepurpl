"""PostgreSQL persistence for audit jobs and completed, normalized reports.

This module stores job state and reports only. It does not retrieve source code or
execute scanners (see ``worker.py``). Every read is scoped to an actor to prevent
cross-tenant access, and every job state transition is a guarded, atomic UPDATE.
"""

# SQL query strings and their expressions are intentionally kept readable.
# ruff: noqa: E501, I001

from __future__ import annotations

import tempfile
from pathlib import Path

import json
from dataclasses import asdict
from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from cerbere_flow.audit import ALL_ENGINES, KNOWN_ENGINES, AuditReport, report_to_dict
from cerbere_flow.jobs import MAX_ACTIVE_JOBS_PER_ACTOR, AuditJob, QuotaExceeded

MAX_ERROR_LENGTH = 500


def _owner(actor_id: str) -> str:
    owner = actor_id.strip()
    if not owner or len(owner) > 200:
        raise ValueError("actor_id must contain between 1 and 200 characters")
    return owner


def _as_jsonb(value: object) -> Jsonb:
    return Jsonb(value, dumps=lambda item: json.dumps(item, default=str, ensure_ascii=False))


def _insert_findings(connection: Any, audit_id: UUID, report: AuditReport) -> None:
    for finding in report.findings:
        connection.execute(
            """
            INSERT INTO findings (
                audit_id, finding_id, fingerprint, source, severity, status, payload
            ) VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                audit_id,
                finding.finding_id,
                finding.evidence.fingerprint,
                finding.evidence.source,
                finding.severity.value,
                finding.status.value,
                _as_jsonb(asdict(finding)),
            ),
        )


__all__ = ["AuditJob", "PostgresAuditStore", "QuotaExceeded"]


class PostgresAuditStore:
    """Small transaction-scoped PostgreSQL repository."""

    def __init__(self, dsn: str) -> None:
        if not dsn.strip():
            raise ValueError("PostgreSQL DSN must not be empty")
        self._dsn = dsn

    # ------------------------------------------------------------------ reports

    def persist_report(self, report: AuditReport, *, actor_id: str) -> UUID:
        """Persist a complete report and its findings atomically (synchronous path)."""
        owner = _owner(actor_id)
        audit_id = uuid4()
        document = report_to_dict(report)
        schema_version = document.get("schema_version")
        if not isinstance(schema_version, int):
            raise ValueError("Audit report schema_version must be an integer")

        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            with connection.transaction():
                connection.execute(
                    """
                    INSERT INTO audits (
                        id, actor_id, repository, commit_sha, source_kind,
                        schema_version, status, report, finished_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, 'completed', %s, now())
                    """,
                    (
                        audit_id,
                        owner,
                        report.repository,
                        report.commit_sha,
                        report.source_kind,
                        schema_version,
                        _as_jsonb(document),
                    ),
                )
                _insert_findings(connection, audit_id, report)
        return audit_id

    def get_report(self, audit_id: UUID, *, actor_id: str) -> dict[str, Any] | None:
        """Return a completed report only when it belongs to the requesting actor."""
        owner = _owner(actor_id)
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            row = connection.execute(
                "SELECT report FROM audits "
                "WHERE id = %s AND actor_id = %s AND status = 'completed'",
                (audit_id, owner),
            ).fetchone()
        if row is None:
            return None
        report = row["report"]
        if not isinstance(report, dict):
            raise ValueError("Stored audit report is not a JSON object")
        return report

    def get_remediation_source(self, audit_id: UUID, *, actor_id: str) -> dict[str, Any] | None:
        """Return the source coordinates for an actor-owned completed GitHub audit."""
        owner = _owner(actor_id)
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            row = connection.execute(
                """
                SELECT source_kind, source_ref, repository, commit_sha, engines
                FROM audits
                WHERE id = %s AND actor_id = %s AND status = 'completed'
                """,
                (audit_id, owner),
            ).fetchone()
        return None if row is None else dict(row)

    def list_findings(self, audit_id: UUID, *, actor_id: str) -> list[dict[str, Any]] | None:
        """List normalized findings; None means absent or not owned by actor."""
        owner = _owner(actor_id)
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            owned = connection.execute(
                "SELECT 1 FROM audits WHERE id = %s AND actor_id = %s",
                (audit_id, owner),
            ).fetchone()
            if owned is None:
                return None
            rows = connection.execute(
                """
                SELECT payload
                FROM findings
                WHERE audit_id = %s
                ORDER BY CASE severity
                    WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
                    WHEN 'low' THEN 3 WHEN 'info' THEN 4 ELSE 5
                END, finding_id
                """,
                (audit_id,),
            ).fetchall()
        findings: list[dict[str, Any]] = []
        for row in rows:
            payload = row["payload"]
            if not isinstance(payload, dict):
                raise ValueError("Stored finding payload is not a JSON object")
            findings.append(payload)
        return findings


    def list_findings_page(
        self, *, actor_id: str, limit: int = 25, offset: int = 0,
        severity: str | None = None, lifecycle_status: str | None = None,
        query: str | None = None, include_test_demo: bool = True,
    ) -> dict[str, Any]:
        """Return an actor-wide, filtered and paginated findings page with global totals."""
        owner = _owner(actor_id)
        if not 1 <= limit <= 100 or offset < 0:
            raise ValueError("Invalid findings pagination")
        if severity and severity not in {"critical", "high", "medium", "low", "info", "unknown"}:
            raise ValueError("Invalid severity filter")
        if lifecycle_status and lifecycle_status not in {"open", "fixed", "ignored"}:
            raise ValueError("Invalid lifecycle status filter")
        term = (query or "").strip()[:200]
        pattern = f"%{term}%"
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            filters = """
                a.actor_id = %s
                AND (%s::text IS NULL OR f.severity = %s)
                AND (%s::text IS NULL OR COALESCE(s.status, 'open') = %s)
                AND (%s OR replace(COALESCE(f.payload->'evidence'->>'file_path', ''), chr(92), '/') !~* '(^|/)(tests|examples|benchmarks)(/|$)')
                AND (%s = '' OR f.payload->>'title' ILIKE %s
                     OR COALESCE(f.payload->'evidence'->>'file_path', '') ILIKE %s
                     OR COALESCE(f.payload->'evidence'->>'rule_id', '') ILIKE %s)
            """
            params = (owner, severity, severity, lifecycle_status, lifecycle_status,
                      include_test_demo, term, pattern, pattern, pattern)
            totals = connection.execute(
                f"""
                SELECT count(*) AS total
                FROM findings f JOIN audits a ON a.id = f.audit_id
                LEFT JOIN finding_states s ON s.audit_id = f.audit_id AND s.finding_id = f.finding_id
                WHERE {filters}
                """,
                params,
            ).fetchone()
            counts = connection.execute(
                """
                SELECT
                    count(*) FILTER (WHERE COALESCE(s.status, 'open') = 'open') AS open,
                    count(*) FILTER (WHERE COALESCE(s.status, 'open') = 'fixed') AS fixed,
                    count(*) FILTER (WHERE COALESCE(s.status, 'open') = 'ignored') AS ignored
                FROM findings f JOIN audits a ON a.id = f.audit_id
                LEFT JOIN finding_states s ON s.audit_id = f.audit_id AND s.finding_id = f.finding_id
                WHERE a.actor_id = %s
                  AND (%s OR COALESCE(f.payload->'evidence'->>'file_path', '') !~* '(^|/)(tests|examples|benchmarks)(/|$)')
                """,
                (owner, include_test_demo),
            ).fetchone()
            rows = connection.execute(
                f"""
                SELECT f.audit_id, a.repository, a.created_at, f.finding_id,
                       f.payload || jsonb_build_object(
                         'lifecycle_status', COALESCE(s.status, 'open'),
                         'ignore_reason', s.ignore_reason,
                         'lifecycle_updated_at', s.updated_at
                       ) AS payload
                FROM findings f JOIN audits a ON a.id = f.audit_id
                LEFT JOIN finding_states s ON s.audit_id = f.audit_id AND s.finding_id = f.finding_id
                WHERE {filters}
                ORDER BY CASE f.severity
                    WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
                    WHEN 'low' THEN 3 WHEN 'info' THEN 4 ELSE 5
                END, a.created_at DESC, f.finding_id
                LIMIT %s OFFSET %s
                """,
                (*params, limit, offset),
            ).fetchall()
        return {
            "findings": [
                {
                    "audit_id": str(row["audit_id"]),
                    "repository": row["repository"],
                    "created_at": row["created_at"].isoformat() if row["created_at"] else None,
                    **row["payload"],
                }
                for row in rows
            ],
            "total": int(totals["total"] if totals else 0),
            "counts": {
                "open": int(counts["open"] if counts else 0),
                "fixed": int(counts["fixed"] if counts else 0),
                "ignored": int(counts["ignored"] if counts else 0),
            },
            "limit": limit,
            "offset": offset,
        }

    def set_finding_lifecycle(
        self, audit_id: UUID, finding_id: str, *, actor_id: str,
        lifecycle_status: str, ignore_reason: str | None = None,
    ) -> dict[str, Any] | None:
        """Persist a user-owned finding's lifecycle state; None means not found/owned."""
        owner = _owner(actor_id)
        if lifecycle_status not in {"open", "fixed", "ignored"}:
            raise ValueError("Invalid finding lifecycle status")
        reason = (ignore_reason or "").strip()
        if lifecycle_status == "ignored" and not reason:
            raise ValueError("A reason is required when ignoring a finding")
        if lifecycle_status != "ignored":
            reason = ""
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            row = connection.execute(
                """
                INSERT INTO finding_states (audit_id, finding_id, status, ignore_reason, updated_at)
                SELECT f.audit_id, f.finding_id, %s, NULLIF(%s, ''), now()
                FROM findings f JOIN audits a ON a.id = f.audit_id
                WHERE f.audit_id = %s AND f.finding_id = %s AND a.actor_id = %s
                ON CONFLICT (audit_id, finding_id) DO UPDATE
                  SET status = EXCLUDED.status, ignore_reason = EXCLUDED.ignore_reason,
                      updated_at = now()
                RETURNING status, ignore_reason, updated_at
                """,
                (lifecycle_status, reason, audit_id, finding_id, owner),
            ).fetchone()
        if row is None:
            return None
        return {
            "audit_id": str(audit_id), "finding_id": finding_id,
            "lifecycle_status": row["status"], "ignore_reason": row["ignore_reason"],
            "updated_at": row["updated_at"].isoformat() if row["updated_at"] else None,
        }

    # --------------------------------------------------------------- job states

    def get_state(self, audit_id: UUID, *, actor_id: str) -> dict[str, Any] | None:
        """Lifecycle summary (no report body); None when absent or not owned."""
        owner = _owner(actor_id)
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            row = connection.execute(
                """
                SELECT id, status, source_kind, repository, error, created_at, finished_at
                FROM audits WHERE id = %s AND actor_id = %s
                """,
                (audit_id, owner),
            ).fetchone()
        return None if row is None else _state(row)

    def list_audits(
        self, *, actor_id: str, limit: int = 20, before: datetime | None = None
    ) -> list[dict[str, Any]]:
        """Newest-first page of the actor's audits (keyset pagination on created_at)."""
        owner = _owner(actor_id)
        if not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            rows = connection.execute(
                """
                SELECT id, status, source_kind, repository, error, created_at, finished_at
                FROM audits
                WHERE actor_id = %s AND (%s::timestamptz IS NULL OR created_at < %s)
                ORDER BY created_at DESC
                LIMIT %s
                """,
                (owner, before, before, limit),
            ).fetchall()
        return [_state(row) for row in rows]

    def active_job_count(self, *, actor_id: str) -> int:
        owner = _owner(actor_id)
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            row = connection.execute(
                "SELECT count(*) AS n FROM audits "
                "WHERE actor_id = %s AND status IN ('queued', 'running')",
                (owner,),
            ).fetchone()
        return int(row["n"]) if row else 0

    def create_job(
        self,
        *,
        actor_id: str,
        source_kind: str,
        repository: str,
        source_ref: str | None = None,
        upload_path: str | None = None,
        engines: tuple[str, ...] = ALL_ENGINES,
        max_active: int = MAX_ACTIVE_JOBS_PER_ACTOR,
    ) -> UUID:
        """Queue an audit. The per-actor quota check and insert are atomic."""
        owner = _owner(actor_id)
        if source_kind not in ("github", "zip", "domain", "github_domain"):
            raise ValueError("Unsupported source kind for queued audits")
        if source_kind in ("github", "domain", "github_domain") and not source_ref:
            raise ValueError("A source URL is required")
        if source_kind == "zip" and not upload_path:
            raise ValueError("An uploaded archive path is required")
        if not engines or set(engines) - set(KNOWN_ENGINES):
            raise ValueError(f"Engines must be a non-empty subset of {KNOWN_ENGINES}")

        audit_id = uuid4()
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            with connection.transaction():
                # Serialise concurrent submissions of one actor so the quota cannot be raced.
                connection.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (owner,))
                row = connection.execute(
                    "SELECT count(*) AS n FROM audits "
                    "WHERE actor_id = %s AND status IN ('queued', 'running')",
                    (owner,),
                ).fetchone()
                if row and int(row["n"]) >= max_active:
                    raise QuotaExceeded
                connection.execute(
                    """
                    INSERT INTO audits (
                        id, actor_id, repository, source_kind, status,
                        source_ref, upload_path, engines
                    ) VALUES (%s, %s, %s, %s, 'queued', %s, %s, %s)
                    """,
                    (
                        audit_id, owner, repository, source_kind,
                        source_ref, upload_path, list(engines),
                    ),
                )
                if upload_path:
                    _store_upload(connection, audit_id, upload_path)
        if upload_path:
            Path(upload_path).unlink(missing_ok=True)  # the database now holds it
        return audit_id

    def claim_next_job(self) -> AuditJob | None:
        """Atomically take the oldest queued job; concurrent workers never share one."""
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            with connection.transaction():
                row = connection.execute(
                    """
                    UPDATE audits SET status = 'running', claimed_at = now(),
                                      attempts = attempts + 1
                    WHERE id = (
                        SELECT id FROM audits WHERE status = 'queued'
                        ORDER BY created_at
                        FOR UPDATE SKIP LOCKED
                        LIMIT 1
                    )
                    RETURNING id, actor_id, source_kind, source_ref, upload_path, engines
                    """
                ).fetchone()
        if row is None:
            return None
        upload_path = row["upload_path"]
        if upload_path and not Path(upload_path).is_file():
            upload_path = self._restore_upload(row["id"]) or upload_path
        return AuditJob(
            audit_id=row["id"],
            actor_id=row["actor_id"],
            source_kind=row["source_kind"],
            source_ref=row["source_ref"],
            upload_path=upload_path,
            engines=tuple(row["engines"] or ALL_ENGINES),
        )

    def _restore_upload(self, audit_id: UUID) -> str | None:
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            row = connection.execute(
                "SELECT content FROM audit_uploads WHERE audit_id = %s", (audit_id,)
            ).fetchone()
        if row is None:
            return None
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as handle:
            handle.write(row["content"])
        return handle.name

    def complete_job(self, audit_id: UUID, report: AuditReport) -> None:
        """Store the report of a running job and finish it, atomically."""
        document = report_to_dict(report)
        schema_version = document.get("schema_version")
        if not isinstance(schema_version, int):
            raise ValueError("Audit report schema_version must be an integer")
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            with connection.transaction():
                updated = connection.execute(
                    """
                    UPDATE audits
                    SET status = 'completed', report = %s, commit_sha = %s,
                        repository = %s, schema_version = %s, error = NULL,
                        upload_path = NULL, finished_at = now()
                    WHERE id = %s AND status = 'running'
                    """,
                    (
                        _as_jsonb(document), report.commit_sha, report.repository,
                        schema_version, audit_id,
                    ),
                )
                if updated.rowcount != 1:
                    raise ValueError("Audit is not in the running state")
                _insert_findings(connection, audit_id, report)
                _drop_uploads(connection)

    def fail_job(self, audit_id: UUID, error: str) -> None:
        """Mark a running job failed with a sanitised, bounded message."""
        message = error.strip()[:MAX_ERROR_LENGTH] or "Audit failed"
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            with connection.transaction():
                connection.execute(
                    """
                    UPDATE audits SET status = 'failed', error = %s,
                                      upload_path = NULL, finished_at = now()
                    WHERE id = %s AND status = 'running'
                    """,
                    (message, audit_id),
                )
                _drop_uploads(connection)

    def recover_stale_jobs(
        self, *, older_than_seconds: int = 1800, max_attempts: int = 3
    ) -> tuple[int, int]:
        """Requeue jobs whose worker died; fail those that exhausted their attempts.

        Returns (requeued, failed).
        """
        if older_than_seconds < 1 or max_attempts < 1:
            raise ValueError("older_than_seconds and max_attempts must be positive")
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            with connection.transaction():
                failed = connection.execute(
                    """
                    UPDATE audits SET status = 'failed', finished_at = now(),
                        error = 'Audit timed out repeatedly and was abandoned',
                        upload_path = NULL
                    WHERE status = 'running' AND attempts >= %s
                      AND claimed_at < now() - make_interval(secs => %s)
                    """,
                    (max_attempts, older_than_seconds),
                ).rowcount
                requeued = connection.execute(
                    """
                    UPDATE audits SET status = 'queued', claimed_at = NULL
                    WHERE status = 'running' AND attempts < %s
                      AND claimed_at < now() - make_interval(secs => %s)
                    """,
                    (max_attempts, older_than_seconds),
                ).rowcount
                _drop_uploads(connection)
        return requeued, failed


def _store_upload(connection: Any, audit_id: UUID, upload_path: str) -> None:
    if not Path(upload_path).is_file():
        return  # the worker then reports the missing upload
    connection.execute(
        "INSERT INTO audit_uploads (audit_id, content) VALUES (%s, %s)",
        (audit_id, Path(upload_path).read_bytes()),
    )


def _drop_uploads(connection: Any) -> None:
    """Customer archives are deleted as soon as their job is over."""
    connection.execute(
        "DELETE FROM audit_uploads u USING audits a "
        "WHERE u.audit_id = a.id AND a.status IN ('completed', 'failed')"
    )


def _state(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "audit_id": str(row["id"]),
        "status": row["status"],
        "source_kind": row["source_kind"],
        "repository": row["repository"],
        "error": row["error"],
        "created_at": row["created_at"].isoformat() if row["created_at"] else None,
        "finished_at": row["finished_at"].isoformat() if row["finished_at"] else None,
    }
