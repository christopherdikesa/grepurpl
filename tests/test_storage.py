from __future__ import annotations

from contextlib import AbstractContextManager
from uuid import UUID

import pytest

import cerbere_flow.storage as storage
from cerbere_flow.audit import AuditReport
from cerbere_flow.engines import EngineResult
from cerbere_flow.github import RetrievedRepository
from cerbere_flow.inventory import Inventory
from cerbere_flow.models import CheckCoverage, Evidence, Finding, FindingStatus, Severity
from cerbere_flow.scoring import ScoreResult


class FakeTransaction(AbstractContextManager[None]):
    def __enter__(self) -> None:
        return None

    def __exit__(self, *args: object) -> None:
        return None


class FakeConnection:
    def __init__(self) -> None:
        self.calls: list[tuple[str, object]] = []
        self.rows: list[dict[str, object]] = []
        self.row: dict[str, object] | None = None

    def __enter__(self) -> FakeConnection:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def transaction(self) -> FakeTransaction:
        return FakeTransaction()

    def execute(self, query: str, params: object = None) -> FakeConnection:
        self.calls.append((query, params))
        return self

    def fetchone(self) -> dict[str, object] | None:
        return self.row

    def fetchall(self) -> list[dict[str, object]]:
        return self.rows


def make_report() -> AuditReport:
    finding = Finding(
        finding_id="finding-1",
        title="SQL injection",
        severity=Severity.HIGH,
        status=FindingStatus.DETECTED,
        evidence=Evidence(
            source="semgrep",
            rule_id="python.sql-injection",
            scanner_version="1.2",
            commit_sha="a" * 40,
            evidence_hash="sha256:" + "b" * 64,
            file_path="src/app.py",
            fingerprint="sha256:" + "c" * 64,
        ),
    )
    return AuditReport(
        source_kind="github",
        repository="owner/project",
        commit_sha="a" * 40,
        rules_digest="sha256:" + "d" * 64,
        inventory=Inventory(
            files_seen=1,
            files_analyzed=1,
            bytes_analyzed=10,
            languages=("python",),
            manifests=(),
            skipped_files=(),
            truncated=False,
        ),
        retrieval=RetrievedRepository(
            repository="owner/project",
            commit_sha="a" * 40,
            default_branch="main",
            files_written=1,
            bytes_written=10,
            skipped_files=(),
        ),
        engines=(EngineResult("semgrep", "1.2", "success", (finding,)),),
        coverage=CheckCoverage(4, 4),
        score=ScoreResult(
            score=90,
            score_status="ready",
            risk_points=10,
            confirmed_findings=0,
            unconfirmed_signals=1,
            excluded_false_positives=0,
            rule_execution_ratio=1.0,
            score_model_version="observed-risk-v0.1",
            interpretation="test score",
        ),
        limitations=(),
    )


def test_persist_report_writes_audit_and_normalized_findings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    connection = FakeConnection()
    monkeypatch.setattr(storage.psycopg, "connect", lambda *a, **k: connection)

    audit_id = storage.PostgresAuditStore("postgresql://unused").persist_report(
        make_report(), actor_id="team-123"
    )

    assert isinstance(audit_id, UUID)
    assert len(connection.calls) == 2
    assert "INSERT INTO audits" in connection.calls[0][0]
    assert "INSERT INTO findings" in connection.calls[1][0]
    assert connection.calls[0][1][1] == "team-123"  # type: ignore[index]


def test_store_rejects_empty_actor_before_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_connect(*args: object, **kwargs: object) -> FakeConnection:
        raise AssertionError("database must not be opened")

    monkeypatch.setattr(storage.psycopg, "connect", fail_connect)
    with pytest.raises(ValueError, match="actor_id"):
        storage.PostgresAuditStore("postgresql://unused").persist_report(
            make_report(), actor_id=" "
        )


def test_get_report_is_scoped_to_actor(monkeypatch: pytest.MonkeyPatch) -> None:
    connection = FakeConnection()
    connection.row = {"report": {"repository": "owner/project"}}
    monkeypatch.setattr(storage.psycopg, "connect", lambda *a, **k: connection)
    result = storage.PostgresAuditStore("postgresql://unused").get_report(
        UUID("00000000-0000-0000-0000-000000000001"), actor_id="team-123"
    )
    assert result == {"repository": "owner/project"}
    query, params = connection.calls[0]
    assert "actor_id = %s" in query
    assert params == (UUID("00000000-0000-0000-0000-000000000001"), "team-123")


def test_list_findings_returns_none_for_unowned_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    connection = FakeConnection()
    connection.row = None
    monkeypatch.setattr(storage.psycopg, "connect", lambda *a, **k: connection)
    result = storage.PostgresAuditStore("postgresql://unused").list_findings(
        UUID("00000000-0000-0000-0000-000000000001"), actor_id="other-team"
    )
    assert result is None
    assert len(connection.calls) == 1
