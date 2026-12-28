"""Real-PostgreSQL tests: public scans, schedules, diffs, inbox, RLS (needs CERBERE_TEST_DSN)."""

from __future__ import annotations

import os
import threading
from datetime import UTC, datetime, timedelta

import pytest

psycopg = pytest.importorskip("psycopg")
from test_storage_postgres import _finding, _report, dsn  # noqa: E402, F401

from cerbere_flow.jobs import PUBLIC_ACTOR, QuotaExceeded, RateLimited  # noqa: E402
from cerbere_flow.models import Severity  # noqa: E402
from cerbere_flow.platform_store import PostgresPlatformStore, hash_ip  # noqa: E402

pytestmark = pytest.mark.skipif(not os.environ.get("CERBERE_TEST_DSN"), reason="no test DSN")
URL = "https://github.com/octo/demo"


def scan(store, ip="ip-a", **kw):  # type: ignore[no-untyped-def]
    return store.create_public_scan(ip_hash=ip, repository="octo/demo", source_ref=URL, **kw)


def test_every_table_has_row_level_security(dsn) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    with psycopg.connect(dsn) as c:
        rows = c.execute(
            "SELECT relname, relrowsecurity FROM pg_class WHERE relkind = 'r' "
            "AND relnamespace = current_schema()::regnamespace AND relname = ANY(%s)",
            ([
                "audits", "findings", "public_scans", "schedules", "inbox_messages",
                "ownership_claims", "badges",
            ],),
        ).fetchall()
    assert len(rows) == 7 and all(secured for _, secured in rows)


def test_public_scan_rate_limit_is_per_visitor(dsn) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    store = PostgresPlatformStore(dsn)
    for _ in range(3):
        scan(store, per_hour=3)
    with pytest.raises(RateLimited) as limited:
        scan(store, per_hour=3)
    assert 60 <= limited.value.retry_after <= 3600
    scan(store, ip="someone-else", per_hour=3)  # other visitors are unaffected


def test_public_scan_global_cap_and_concurrency(dsn) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    store = PostgresPlatformStore(dsn)
    outcomes: list[str] = []

    def go(i: int) -> None:
        try:
            scan(store, ip=f"v{i}", max_global_active=4)
            outcomes.append("ok")
        except QuotaExceeded:
            outcomes.append("busy")

    threads = [threading.Thread(target=go, args=(i,)) for i in range(10)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert outcomes.count("ok") == 4 and outcomes.count("busy") == 6


def test_teaser_exposes_counts_only_and_claim_moves_ownership(dsn) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    store = PostgresPlatformStore(dsn)
    scan_id = scan(store)
    queued = store.get_public_teaser(scan_id)
    assert queued is not None and queued["status"] == "queued" and queued["engines"] == []
    assert store.claim_next_job() is not None
    store.complete_job(scan_id, _report(Severity.HIGH, Severity.HIGH, Severity.LOW))
    teaser = store.get_public_teaser(scan_id)
    assert teaser is not None
    assert teaser["finding_counts"] == {"high": 2, "low": 1} and teaser["finding_total"] == 3
    assert teaser["engines"] == [{"engine": "semgrep", "status": "success"}]  # what really ran
    assert "title" not in str(teaser) and "file_path" not in str(teaser)
    assert store.get_report(scan_id, actor_id="alice") is None  # anonymous: not readable by users

    assert store.claim_public_scan(scan_id, actor_id="alice") is True
    assert store.claim_public_scan(scan_id, actor_id="mallory") is False  # already claimed
    assert store.get_report(scan_id, actor_id="alice") is not None
    assert store.get_report(scan_id, actor_id="mallory") is None
    with pytest.raises(ValueError):
        store.claim_public_scan(scan_id, actor_id=PUBLIC_ACTOR)


def test_traction_counts_visitors_without_storing_ips(dsn) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    store = PostgresPlatformStore(dsn)
    for ip in ("a", "a", "b"):
        scan(store, ip=ip, per_hour=9)
    claimed = scan(store, ip="c")
    store.claim_public_scan(claimed, actor_id="alice")
    (today,) = store.traction_stats(days=7)
    assert (today["scans"], today["visitors"], today["claimed"]) == (4, 3, 1)
    with psycopg.connect(dsn) as c:
        stored = c.execute("SELECT string_agg(ip_hash, ',') FROM public_scans").fetchone()[0]  # type: ignore[index]
    assert "." not in stored and len(hash_ip("1.2.3.4", "salt")) == 32


def test_ip_hash_is_salted_and_rotates_daily() -> None:
    now = datetime(2026, 12, 22, tzinfo=UTC)
    assert hash_ip("1.2.3.4", "s", day=now) == hash_ip("1.2.3.4", "s", day=now)
    assert hash_ip("1.2.3.4", "s", day=now) != hash_ip("1.2.3.4", "other", day=now)
    assert hash_ip("1.2.3.4", "s", day=now) != hash_ip("1.2.3.4", "s", day=now + timedelta(days=1))


def test_schedules_lifecycle_quota_and_isolation(dsn) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    store = PostgresPlatformStore(dsn)
    sid = store.create_schedule(
        actor_id="alice", repository="octo/demo", source_ref=URL, interval_hours=12
    )
    with pytest.raises(ValueError, match="already scheduled"):
        store.create_schedule(
            actor_id="alice", repository="octo/demo", source_ref=URL, interval_hours=6
        )
    with pytest.raises(ValueError):
        store.create_schedule(actor_id="alice", repository="x/y", source_ref="u", interval_hours=0)
    assert store.list_schedules(actor_id="bob") == []
    assert store.update_schedule(sid, actor_id="bob", enabled=False) is False
    assert store.delete_schedule(sid, actor_id="bob") is False

    due = store.claim_due_schedules()
    assert [d["id"] for d in due] == [sid]
    assert store.claim_due_schedules() == []  # advanced by 12h: not due again
    store.update_schedule(sid, actor_id="alice", enabled=False)
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute("UPDATE schedules SET next_run_at = now() - interval '1 hour'")
    assert store.claim_due_schedules() == []  # disabled schedules never run
    assert store.delete_schedule(sid, actor_id="alice") is True

    for i in range(5):
        store.create_schedule(
            actor_id="carol", repository=f"o/r{i}", source_ref=f"{URL}{i}", interval_hours=24
        )
    with pytest.raises(QuotaExceeded):
        store.create_schedule(
            actor_id="carol", repository="o/extra", source_ref=f"{URL}x", interval_hours=24
        )


def test_audit_diff_reports_new_resolved_and_unchanged(dsn) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    from dataclasses import replace

    from cerbere_flow.engines import EngineResult

    store = PostgresPlatformStore(dsn)

    def audit(*ids: str):  # type: ignore[no-untyped-def]
        base = _report()
        findings = tuple(_finding(i, Severity.HIGH) for i in ids)
        return store.persist_report(
            replace(base, engines=(EngineResult("semgrep", "1", "success", findings),)),
            actor_id="alice",
        )

    first = audit("a", "b")
    assert store.audit_diff(first, actor_id="alice") == {  # type: ignore[comparison-overlap]
        "audit_id": str(first),
        "previous_audit_id": None,
    }
    second = audit("b", "c")
    diff = store.audit_diff(second, actor_id="alice")
    assert diff is not None and diff["previous_audit_id"] == str(first) and diff["comparable"]
    assert [f["title"] for f in diff["new"]] == ["c"]
    assert [f["title"] for f in diff["resolved"]] == ["a"]
    assert diff["unchanged"] == 1
    assert store.audit_diff(second, actor_id="mallory") is None


def test_inbox_is_per_user_newest_first_and_validated(dsn) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    store = PostgresPlatformStore(dsn)
    first = store.add_message(actor_id="alice", sender="user", body="scan please")
    store.add_message(
        actor_id="alice",
        sender="yellow",
        body="on it",
        in_reply_to=__import__("uuid").UUID(first["id"]),
    )
    store.add_message(actor_id="bob", sender="user", body="private")
    assert [m["sender"] for m in store.list_messages(actor_id="alice")] == ["yellow", "user"]
    assert len(store.list_messages(actor_id="bob")) == 1
    with pytest.raises(ValueError):
        store.add_message(actor_id="alice", sender="hacker", body="x")
    with pytest.raises(ValueError):
        store.add_message(actor_id="alice", sender="user", body="  ")
    with pytest.raises(ValueError):
        store.add_message(actor_id="alice", sender="user", body="x" * 4001)


def test_ownership_claims_badges_and_latest_report_are_persisted(dsn) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    import time
    from dataclasses import replace

    store = PostgresPlatformStore(dsn)
    claim = store.save_claim("alice", "domain", "acme.com", "token-a")
    assert claim["token"] == "token-a" and claim["verified_at"] is None
    assert store.get_claim("alice", "domain", "acme.com")["token"] == "token-a"  # type: ignore[index]
    assert store.get_claim("bob", "domain", "acme.com") is None
    store.mark_verified("alice", "domain", "acme.com")
    assert store.get_claim("alice", "domain", "acme.com")["verified_at"] is not None  # type: ignore[index]

    badge_id = store.create_badge("alice", "domain", "acme.com")
    assert store.get_badge(badge_id)["actor_id"] == "alice"  # type: ignore[index]
    assert store.delete_badge(badge_id, "bob") is False

    before = replace(_report(Severity.HIGH), source_kind="domain", repository="acme.com")
    after = replace(_report(), source_kind="domain", repository="acme.com")
    store.persist_report(before, actor_id="alice")
    time.sleep(0.01)
    store.persist_report(after, actor_id="alice")
    latest = store.latest_report("alice", "domain", "acme.com")
    assert latest is not None
    assert latest["previous_report"]["findings"][0]["severity"] == "high"
    assert store.delete_badge(badge_id, "alice") is True
