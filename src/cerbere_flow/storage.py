"""PostgreSQL persistence for completed, normalized audit reports.

This module stores reports only. It does not retrieve source code, execute scanners,
or enqueue work. Every read is scoped to an actor to prevent cross-tenant access.
"""

from __future__ import annotations

import json
from typing import Any
from uuid import UUID, uuid4

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from cerbere_flow.audit import AuditReport, report_to_dict


class PostgresAuditStore:
    """Small transaction-scoped PostgreSQL repository."""

    def __init__(self, dsn: str) -> None:
        if not dsn.strip():
            raise ValueError("PostgreSQL DSN must not be empty")
        self._dsn = dsn

    def persist_report(self, report: AuditReport, *, actor_id: str) -> UUID:
        """Persist a complete report and its findings atomically."""
        owner = actor_id.strip()
        if not owner or len(owner) > 200:
            raise ValueError("actor_id must contain between 1 and 200 characters")

        audit_id = uuid4()
        document = report_to_dict(report)

        def as_jsonb(value: object) -> Jsonb:
            return Jsonb(
                value, dumps=lambda item: json.dumps(item, default=str, ensure_ascii=False)
            )

        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            with connection.transaction():
                connection.execute(
                    """
                    INSERT INTO audits (
                        id, actor_id, repository, commit_sha, source_kind,
                        schema_version, status, report
                    ) VALUES (%s, %s, %s, %s, %s, %s, 'completed', %s)
                    """,
                    (
                        audit_id,
                        owner,
                        report.repository,
                        report.commit_sha,
                        report.source_kind,
                        int(document["schema_version"]),
                        as_jsonb(document),
                    ),
                )
                for finding in report.findings:
                    payload = as_jsonb({
                        "finding_id": finding.finding_id,
                        "title": finding.title,
                        "severity": finding.severity,
                        "status": finding.status,
                        "description": finding.description,
                        "cwe_ids": finding.cwe_ids,
                        "cvss_vector": finding.cvss_vector,
                        "evidence": finding.evidence,
                    })
                    connection.execute(
                        """
                        INSERT INTO findings (
                            audit_id, finding_id, fingerprint, source,
                            severity, status, payload
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            audit_id,
                            finding.finding_id,
                            finding.evidence.fingerprint,
                            finding.evidence.source,
                            finding.severity.value,
                            finding.status.value,
                            payload,
                        ),
                    )
        return audit_id

    def get_report(self, audit_id: UUID, *, actor_id: str) -> dict[str, Any] | None:
        """Return a report only when it belongs to the requesting actor."""
        owner = actor_id.strip()
        if not owner:
            raise ValueError("actor_id must not be empty")
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            row = connection.execute(
                """
                SELECT report
                FROM audits
                WHERE id = %s AND actor_id = %s
                """,
                (audit_id, owner),
            ).fetchone()
        if row is None:
            return None
        report = row["report"]
        if not isinstance(report, dict):
            raise ValueError("Stored audit report is not a JSON object")
        return report

    def list_findings(
        self, audit_id: UUID, *, actor_id: str
    ) -> list[dict[str, Any]] | None:
        """List normalized findings; None means absent or not owned by actor."""
        owner = actor_id.strip()
        if not owner:
            raise ValueError("actor_id must not be empty")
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
                ORDER BY severity, finding_id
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
