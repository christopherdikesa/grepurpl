from __future__ import annotations

import os
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from test_storage_postgres import _report, dsn  # noqa: F401

from cerbere_flow.api import create_app
from cerbere_flow.jobs import PUBLIC_ACTOR, QuotaExceeded, RateLimited

URL = "https://github.com/octo/demo"


class Fake:
    def __init__(self) -> None:
        self.public: list[dict[str, Any]] = []
        self.raise_on_public: Exception | None = None
        self.claims: list[tuple[Any, str]] = []
        self.schedules: list[dict[str, Any]] = []
        self.messages: list[dict[str, Any]] = []
        self.sched_error: Exception | None = None

    def create_public_scan(self, **kw: Any):  # type: ignore[no-untyped-def]
        if self.raise_on_public:
            raise self.raise_on_public
        self.public.append(kw)
        return uuid4()

    def get_public_teaser(self, scan_id: Any) -> dict[str, Any] | None:
        return {"audit_id": str(scan_id), "status": "completed", "finding_total": 3}

    def claim_public_scan(self, scan_id: Any, *, actor_id: str) -> bool:
        self.claims.append((scan_id, actor_id))
        return actor_id == "alice"

    def create_schedule(self, **kw: Any):  # type: ignore[no-untyped-def]
        if self.sched_error:
            raise self.sched_error
        self.schedules.append(kw)
        return uuid4()

    def list_schedules(self, **kw: Any) -> list[dict[str, Any]]:
        return []

    def update_schedule(self, *a: Any, **kw: Any) -> bool:
        return kw["actor_id"] == "alice"

    def delete_schedule(self, *a: Any, **kw: Any) -> bool:
        return kw["actor_id"] == "alice"

    def audit_diff(self, *a: Any, **kw: Any) -> dict[str, Any] | None:
        return None

    def add_message(
        self, *, actor_id: str, sender: str, body: str, in_reply_to: Any = None
    ):  # type: ignore[no-untyped-def]
        message = {"id": str(uuid4()), "sender": sender, "body": body}
        self.messages.append(message)
        return message

    def list_messages(self, **kw: Any) -> list[dict[str, Any]]:
        return self.messages

    def list_audits(self, **kw: Any) -> list[dict[str, Any]]:
        return []

    def create_job(self, **kw: Any):  # type: ignore[no-untyped-def]
        return uuid4()


def client(store: Fake, actor: str = "alice", **kw: Any) -> TestClient:
    return TestClient(
        create_app(store, actor_dependency=lambda: actor, **kw)  # type: ignore[arg-type]
    )


def test_public_scans_are_off_without_a_salt() -> None:
    response = client(Fake()).post("/v1/public/scans", json={"repository_url": URL})
    assert response.status_code == 501


def test_public_scan_needs_no_login_and_never_stores_the_raw_ip() -> None:
    store = Fake()
    anonymous = TestClient(create_app(store, public_ip_salt="s3cret"))  # type: ignore[arg-type]
    response = anonymous.post("/v1/public/scans", json={"repository_url": URL})
    assert response.status_code == 202 and response.json()["status"] == "queued"
    sent = store.public[0]
    assert sent["repository"] == "octo/demo" and "testclient" not in str(sent)
    assert len(sent["ip_hash"]) == 32


def test_forwarded_ip_is_ignored_without_an_explicit_proxy_allowlist() -> None:
    def hash_for(trust: bool, forwarded: str) -> str:
        store = Fake()
        app = create_app(store, public_ip_salt="s", trust_proxy=trust)  # type: ignore[arg-type]
        TestClient(app).post(
            "/v1/public/scans", json={"repository_url": URL}, headers={"x-forwarded-for": forwarded}
        )
        return store.public[0]["ip_hash"]

    # Enabling proxy parsing alone is insufficient: an explicit trusted CIDR is required.
    assert hash_for(True, "1.1.1.1") == hash_for(True, "2.2.2.2")
    assert hash_for(False, "1.1.1.1") == hash_for(False, "2.2.2.2")


@pytest.mark.parametrize(("error", "code"), [(RateLimited(120), 429), (QuotaExceeded(), 503)])
def test_public_scan_limits(error: Exception, code: int) -> None:
    store = Fake()
    store.raise_on_public = error
    app = create_app(store, public_ip_salt="s")  # type: ignore[arg-type]
    response = TestClient(app).post("/v1/public/scans", json={"repository_url": URL})
    assert response.status_code == code and "retry-after" in response.headers


def test_public_scan_rejects_non_github_urls() -> None:
    app = create_app(Fake(), public_ip_salt="s")  # type: ignore[arg-type]
    for bad in ("https://evil.test/a/b", "http://github.com/a/b", "file:///etc/passwd"):
        assert (
            TestClient(app).post("/v1/public/scans", json={"repository_url": bad}).status_code
            == 422
        )


def test_teaser_is_public_but_claim_needs_a_session() -> None:
    store = Fake()
    anonymous = TestClient(create_app(store, public_ip_salt="s"))  # type: ignore[arg-type]
    scan_id = str(uuid4())
    assert anonymous.get(f"/v1/public/scans/{scan_id}").json()["sign_in_to_unlock"]
    assert anonymous.post(f"/v1/public/scans/{scan_id}/claim").status_code == 401
    assert client(store, "alice").post(f"/v1/public/scans/{scan_id}/claim").status_code == 200
    assert client(store, "mallory").post(f"/v1/public/scans/{scan_id}/claim").status_code == 404


def test_the_anonymous_owner_id_can_never_be_impersonated() -> None:
    response = client(Fake(), PUBLIC_ACTOR).get("/v1/audits")
    assert response.status_code == 401


def test_schedule_endpoints_map_store_outcomes() -> None:
    store = Fake()
    ok = client(store).post("/v1/schedules", json={"repository_url": URL, "interval_hours": 12})
    assert ok.status_code == 201 and store.schedules[0]["interval_hours"] == 12
    for bad in (0, 169):
        assert (
            client(store)
            .post("/v1/schedules", json={"repository_url": URL, "interval_hours": bad})
            .status_code
            == 422
        )
    store.sched_error = ValueError("This repository is already scheduled")
    assert (
        client(store)
        .post("/v1/schedules", json={"repository_url": URL, "interval_hours": 6})
        .status_code
        == 409
    )
    store.sched_error = QuotaExceeded()
    assert (
        client(store)
        .post("/v1/schedules", json={"repository_url": URL, "interval_hours": 6})
        .status_code
        == 429
    )
    sid = uuid4()
    assert (
        client(store, "alice").patch(f"/v1/schedules/{sid}", json={"enabled": False}).status_code
        == 200
    )
    assert (
        client(store, "bob").patch(f"/v1/schedules/{sid}", json={"enabled": False}).status_code
        == 404
    )
    assert client(store, "bob").delete(f"/v1/schedules/{sid}").status_code == 404


def test_inbox_round_trip_and_agent_list() -> None:
    store = Fake()
    sent = client(store).post("/v1/inbox", json={"message": f"scan {URL}"})
    assert sent.status_code == 201
    assert sent.json()["message"]["sender"] == "user" and sent.json()["reply"]["sender"] == "yellow"
    assert client(store).post("/v1/inbox", json={"message": ""}).status_code == 422
    assert client(store).post("/v1/inbox", json={"message": "x" * 2001}).status_code == 422
    assert len(client(store).get("/v1/inbox").json()["messages"]) == 2
    agents = (
        TestClient(create_app(store)).get("/v1/agents").json()["agents"]  # type: ignore[arg-type]
    )
    assert [a["key"] for a in agents] == ["red", "blue", "green", "yellow"]


# ------------------------------------------------- the whole visitor journey, real PostgreSQL

pg = pytest.mark.skipif(not os.environ.get("CERBERE_TEST_DSN"), reason="no test DSN")


@pg
def test_visitor_scans_signs_in_and_claims_the_report(
    dsn,  # noqa: F811
) -> None:  # type: ignore[no-untyped-def]
    from cerbere_flow.models import Severity
    from cerbere_flow.platform_store import PostgresPlatformStore

    store = PostgresPlatformStore(dsn)
    anonymous = TestClient(create_app(store, public_ip_salt="s"))
    scan_id = anonymous.post("/v1/public/scans", json={"repository_url": URL}).json()["scan_id"]
    assert anonymous.get(f"/v1/public/scans/{scan_id}").json()["status"] == "queued"

    job = store.claim_next_job()
    assert job is not None and job.actor_id == PUBLIC_ACTOR
    store.complete_job(job.audit_id, _report(Severity.HIGH, Severity.MEDIUM))
    teaser = anonymous.get(f"/v1/public/scans/{scan_id}").json()
    assert teaser["finding_total"] == 2 and "findings" not in teaser

    # Anonymous visitors cannot read the real report...
    assert anonymous.get(f"/v1/audits/{scan_id}").status_code == 401
    # ...until they sign in and claim it.
    alice = TestClient(create_app(store, actor_dependency=lambda: "alice"))
    assert alice.get(f"/v1/audits/{scan_id}").status_code == 404
    assert alice.post(f"/v1/public/scans/{scan_id}/claim").status_code == 200
    assert alice.get(f"/v1/audits/{scan_id}").status_code == 200
    assert len(alice.get(f"/v1/audits/{scan_id}/findings").json()["findings"]) == 2
