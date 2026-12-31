"""Integration tests against a real PostgreSQL.

Set CERBERE_TEST_DSN (e.g. postgresql://postgres@127.0.0.1:5432/cerbere_test) to run them.
Each test module gets a throw-away schema with both migrations applied.
"""

from __future__ import annotations

import os
import threading
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import pytest

psycopg = pytest.importorskip("psycopg")
from psycopg.conninfo import make_conninfo  # noqa: E402
from test_storage import make_report  # noqa: E402

from cerbere_flow.engines import EngineResult  # noqa: E402
from cerbere_flow.jobs import QuotaExceeded  # noqa: E402
from cerbere_flow.models import Evidence, Finding, FindingStatus, Severity  # noqa: E402
from cerbere_flow.storage import PostgresAuditStore  # noqa: E402

BASE_DSN = os.environ.get("CERBERE_TEST_DSN", "")
MIGRATIONS = Path(__file__).resolve().parent.parent / "migrations"

pytestmark = pytest.mark.skipif(not BASE_DSN, reason="CERBERE_TEST_DSN is not set")


def _apply_migrations(dsn: str) -> None:
    with psycopg.connect(dsn, autocommit=True) as connection:
        for migration in sorted(MIGRATIONS.glob("*.sql")):
            connection.execute(migration.read_text(encoding="utf-8"))  # type: ignore[arg-type]


@pytest.fixture
def dsn() -> Iterator[str]:
    schema = "t_" + uuid4().hex[:12]
    with psycopg.connect(BASE_DSN, autocommit=True) as admin:
        admin.execute(f"CREATE SCHEMA {schema}")  # type: ignore[arg-type]
    scoped = make_conninfo(BASE_DSN, options=f"-c search_path={schema}")
    _apply_migrations(scoped)
    yield scoped
    with psycopg.connect(BASE_DSN, autocommit=True) as admin:
        admin.execute(f"DROP SCHEMA {schema} CASCADE")  # type: ignore[arg-type]


def _finding(finding_id: str, severity: Severity) -> Finding:
    return Finding(
        finding_id=finding_id, title=finding_id, severity=severity,
        status=FindingStatus.DETECTED,
        evidence=Evidence(
            source="semgrep", rule_id="r", scanner_version="1", commit_sha="a" * 40,
            evidence_hash=finding_id, fingerprint="sha256:" + finding_id,
        ),
    )


def _report(*severities: Severity):  # type: ignore[no-untyped-def]
    base = make_report()
    findings = tuple(_finding(f"f-{i}-{s.value}", s) for i, s in enumerate(severities))
    return replace(base, engines=(EngineResult("semgrep", "1", "success", findings),))


def test_migrations_are_idempotent(dsn: str) -> None:
    _apply_migrations(dsn)
    _apply_migrations(dsn)


def test_job_lifecycle_and_report_visibility(dsn: str) -> None:
    store = PostgresAuditStore(dsn)
    audit_id = store.create_job(
        actor_id="tenant-a", source_kind="github", repository="octo/demo",
        source_ref="https://github.com/octo/demo", engines=("semgrep", "gitleaks"),
    )
    state = store.get_state(audit_id, actor_id="tenant-a")
    assert state is not None and state["status"] == "queued"
    assert store.get_report(audit_id, actor_id="tenant-a") is None  # not completed yet

    job = store.claim_next_job()
    assert job is not None and job.audit_id == audit_id
    assert job.engines == ("semgrep", "gitleaks")
    assert (
        store.get_state(audit_id, actor_id="tenant-a")["status"] == "running"
    )  # type: ignore[index]
    assert store.claim_next_job() is None

    store.complete_job(audit_id, _report(Severity.HIGH))
    done = store.get_state(audit_id, actor_id="tenant-a")
    assert done is not None and done["status"] == "completed" and done["finished_at"]
    assert store.get_report(audit_id, actor_id="tenant-a") is not None
    assert len(store.list_findings(audit_id, actor_id="tenant-a") or []) == 1


def test_complete_requires_the_running_state(dsn: str) -> None:
    store = PostgresAuditStore(dsn)
    audit_id = store.create_job(
        actor_id="a", source_kind="github", repository="o/r", source_ref="https://github.com/o/r"
    )
    with pytest.raises(ValueError, match="running"):
        store.complete_job(audit_id, _report())  # still queued: must not be completable


def test_failed_job_keeps_a_bounded_error_and_clears_the_upload(dsn: str) -> None:
    store = PostgresAuditStore(dsn)
    audit_id = store.create_job(
        actor_id="a", source_kind="zip", repository="x.zip", upload_path="/uploads/x.zip"
    )
    assert store.claim_next_job() is not None
    store.fail_job(audit_id, "e" * 2000)
    state = store.get_state(audit_id, actor_id="a")
    assert state is not None and state["status"] == "failed"
    assert len(state["error"]) == 500
    with psycopg.connect(dsn) as connection:
        row = connection.execute(
            "SELECT upload_path FROM audits WHERE id = %s", (audit_id,)
        ).fetchone()
    assert row == (None,)


def test_tenants_cannot_see_each_others_audits(dsn: str) -> None:
    store = PostgresAuditStore(dsn)
    audit_id = store.create_job(
        actor_id="tenant-a", source_kind="github", repository="o/r",
        source_ref="https://github.com/o/r",
    )
    assert store.get_state(audit_id, actor_id="tenant-b") is None
    assert store.list_audits(actor_id="tenant-b") == []
    assert store.list_findings(audit_id, actor_id="tenant-b") is None
    assert store.active_job_count(actor_id="tenant-b") == 0

    job = store.claim_next_job()
    assert job is not None and job.audit_id == audit_id
    store.complete_job(audit_id, _report(Severity.HIGH))
    assert store.get_report(audit_id, actor_id="tenant-a") is not None
    assert store.get_report(audit_id, actor_id="tenant-b") is None
    assert store.list_findings(audit_id, actor_id="tenant-b") is None


def test_quota_is_enforced_atomically_under_concurrency(dsn: str) -> None:
    store = PostgresAuditStore(dsn)
    outcomes: list[str] = []

    def submit() -> None:
        try:
            store.create_job(
                actor_id="tenant-a", source_kind="github", repository="o/r",
                source_ref="https://github.com/o/r", max_active=3,
            )
            outcomes.append("ok")
        except QuotaExceeded:
            outcomes.append("quota")

    threads = [threading.Thread(target=submit) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert outcomes.count("ok") == 3 and outcomes.count("quota") == 9
    assert store.active_job_count(actor_id="tenant-a") == 3


def test_concurrent_workers_never_claim_the_same_job(dsn: str) -> None:
    store = PostgresAuditStore(dsn)
    created = {
        store.create_job(
            actor_id=f"tenant-{i}", source_kind="github", repository="o/r",
            source_ref="https://github.com/o/r",
        )
        for i in range(24)
    }
    claimed: list = []
    lock = threading.Lock()

    def work() -> None:
        while (job := store.claim_next_job()) is not None:
            with lock:
                claimed.append(job.audit_id)

    threads = [threading.Thread(target=work) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(claimed) == 24
    assert set(claimed) == created  # every job claimed exactly once


def test_jobs_are_claimed_oldest_first(dsn: str) -> None:
    store = PostgresAuditStore(dsn)
    ids = [
        store.create_job(
            actor_id=f"t{i}", source_kind="github", repository="o/r",
            source_ref="https://github.com/o/r",
        )
        for i in range(4)
    ]
    assert [store.claim_next_job().audit_id for _ in ids] == ids  # type: ignore[union-attr]


def test_stale_running_jobs_are_requeued_then_abandoned(dsn: str) -> None:
    store = PostgresAuditStore(dsn)
    audit_id = store.create_job(
        actor_id="a", source_kind="github", repository="o/r", source_ref="https://github.com/o/r"
    )

    def age() -> None:
        with psycopg.connect(dsn, autocommit=True) as connection:
            connection.execute(
                "UPDATE audits SET claimed_at = now() - interval '2 hours' WHERE id = %s",
                (audit_id,),
            )

    assert store.claim_next_job() is not None  # attempt 1
    assert store.recover_stale_jobs(older_than_seconds=1800) == (0, 0)  # not stale yet
    age()
    assert store.recover_stale_jobs(older_than_seconds=1800, max_attempts=2) == (1, 0)
    assert store.claim_next_job() is not None  # attempt 2
    age()
    assert store.recover_stale_jobs(older_than_seconds=1800, max_attempts=2) == (0, 1)
    state = store.get_state(audit_id, actor_id="a")
    assert state is not None and state["status"] == "failed"


def test_findings_are_ordered_by_severity_rank(dsn: str) -> None:
    store = PostgresAuditStore(dsn)
    audit_id = store.persist_report(
        _report(Severity.LOW, Severity.MEDIUM, Severity.INFO, Severity.CRITICAL, Severity.HIGH),
        actor_id="a",
    )
    ordered = [f["severity"] for f in store.list_findings(audit_id, actor_id="a") or []]
    assert ordered == ["critical", "high", "medium", "low", "info"]


def test_list_audits_is_newest_first_with_keyset_pagination(dsn: str) -> None:
    store = PostgresAuditStore(dsn)
    ids = [
        str(store.create_job(
            actor_id="a", source_kind="github", repository=f"o/r{i}",
            source_ref="https://github.com/o/r", max_active=10,
        ))
        for i in range(5)
    ]
    first = store.list_audits(actor_id="a", limit=2)
    assert [row["audit_id"] for row in first] == ids[::-1][:2]
    from datetime import datetime

    cursor = datetime.fromisoformat(first[-1]["created_at"])
    second = store.list_audits(actor_id="a", limit=2, before=cursor)
    assert [row["audit_id"] for row in second] == ids[::-1][2:4]


def test_database_refuses_an_inconsistent_report_state(dsn: str) -> None:
    with psycopg.connect(dsn, autocommit=True) as connection:
        with pytest.raises(psycopg.errors.CheckViolation):
            connection.execute(
                "INSERT INTO audits (id, actor_id, repository, source_kind, status) "
                "VALUES (%s, 'a', 'o/r', 'github', 'completed')",  # completed without report
                (uuid4(),),
            )


def test_findings_page_and_lifecycle_are_actor_scoped(dsn: str) -> None:
    store = PostgresAuditStore(dsn)
    audit_id = store.persist_report(
        _report(Severity.LOW, Severity.CRITICAL, Severity.HIGH),
        actor_id="tenant-a",
    )
    first = store.list_findings_page(actor_id="tenant-a", limit=2, offset=0)
    assert first["total"] == 3
    assert [row["severity"] for row in first["findings"]] == ["critical", "high"]
    assert first["counts"] == {"open": 3, "fixed": 0, "ignored": 0}

    finding_id = first["findings"][0]["finding_id"]
    fixed = store.set_finding_lifecycle(
        audit_id, finding_id, actor_id="tenant-a", lifecycle_status="fixed",
    )
    assert fixed is not None and fixed["lifecycle_status"] == "fixed"

    ignored = store.set_finding_lifecycle(
        audit_id, first["findings"][1]["finding_id"], actor_id="tenant-a",
        lifecycle_status="ignored", ignore_reason="Accepted risk for current release",
    )
    assert ignored is not None and ignored["ignore_reason"] == "Accepted risk for current release"

    updated = store.list_findings_page(actor_id="tenant-a", lifecycle_status="fixed")
    assert updated["total"] == 1
    assert updated["counts"] == {"open": 1, "fixed": 1, "ignored": 1}
    assert store.set_finding_lifecycle(
        audit_id, finding_id, actor_id="tenant-b", lifecycle_status="open",
    ) is None
