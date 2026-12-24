from __future__ import annotations

from typing import Any
from uuid import uuid4

import pytest

from cerbere_flow.agents import AGENTS, agents_public, parse_interval_hours, respond
from cerbere_flow.jobs import QuotaExceeded


class Fake:
    def __init__(self) -> None:
        self.jobs: list[dict[str, Any]] = []
        self.schedules: list[dict[str, Any]] = []
        self.audits: list[dict[str, Any]] = []
        self.diff: dict[str, Any] | None = None
        self.quota = False

    def create_job(self, **kw: Any):  # type: ignore[no-untyped-def]
        if self.quota:
            raise QuotaExceeded
        self.jobs.append(kw)
        return uuid4()

    def create_schedule(self, **kw: Any):  # type: ignore[no-untyped-def]
        if self.quota:
            raise QuotaExceeded
        self.schedules.append(kw)
        return uuid4()

    def list_audits(self, **kw: Any) -> list[dict[str, Any]]:
        return self.audits

    def audit_diff(self, audit_id: Any, **kw: Any) -> dict[str, Any] | None:
        return self.diff


@pytest.mark.parametrize(
    ("text", "hours"),
    [
        ("every 12h", 12),
        ("every 6 hours", 6),
        ("toutes les 8 heures", 8),
        ("twice a day", 12),
        ("3 times a day", 8),
        ("2 fois par jour", 12),
        ("daily", 24),
        ("chaque jour", 24),
        ("weekly", 168),
        ("hourly", 1),
        ("scan now", None),
        ("every second", None),
    ],
)
def test_interval_parsing(text: str, hours: int | None) -> None:
    assert parse_interval_hours(text) == hours


def test_scan_request_goes_to_yellow_and_queues_a_job() -> None:
    store = Fake()
    agent, reply = respond(store, "alice", "please scan https://github.com/octo/demo.git now")
    assert agent == "yellow" and "queued" in reply
    assert store.jobs[0]["repository"] == "octo/demo" and store.jobs[0]["actor_id"] == "alice"


def test_schedule_request_creates_a_schedule() -> None:
    store = Fake()
    agent, reply = respond(
        store, "alice", "audit https://github.com/octo/demo toutes les 12 heures"
    )
    assert agent == "yellow" and "every 12h" in reply
    assert store.schedules[0]["interval_hours"] == 12 and store.jobs == []


def test_quota_and_bad_urls_are_handled_gracefully() -> None:
    store = Fake()
    store.quota = True
    assert "too many" in respond(store, "a", "scan https://github.com/octo/demo")[1]
    store.quota = False
    agent, reply = respond(store, "a", "scan https://gitlab.com/octo/demo")
    assert agent == "yellow" and "right now" in reply and store.jobs == []  # help text


def test_red_and_green_never_pretend_unbuilt_features_exist() -> None:
    red, red_reply = respond(Fake(), "a", "please exploit my login")
    assert red == "red" and "can't run exploits yet" in red_reply
    green, green_reply = respond(Fake(), "a", "fix my vulnerable dependencies")
    assert green == "green" and "not live yet" in green_reply and "grepurpl-fix" in green_reply


def test_blue_summarises_the_diff() -> None:
    store = Fake()
    assert "Nothing to compare" in respond(store, "a", "what changed?")[1]
    store.audits = [{"audit_id": str(uuid4()), "status": "running"}]
    assert "running" in respond(store, "a", "any new findings?")[1]
    store.audits = [{"audit_id": str(uuid4()), "status": "completed"}]
    store.diff = {"previous_audit_id": None}
    assert "baseline" in respond(store, "a", "status")[1]
    store.diff = {
        "previous_audit_id": "x",
        "comparable": False,
        "new": [1, 2],
        "resolved": [1],
        "unchanged": 5,
    }
    reply = respond(store, "a", "show regression")[1]
    assert "2 new, 1 resolved, 5 unchanged" in reply and "rules changed" in reply


def test_unknown_message_gets_help_listing_the_four_agents() -> None:
    agent, reply = respond(Fake(), "a", "hello there")
    assert agent == "yellow" and all(a.team in reply for a in AGENTS)


def test_public_agent_list_hides_the_internal_brief() -> None:
    assert [a["key"] for a in agents_public()] == ["red", "blue", "green", "yellow"]
    assert all("brief" not in a for a in agents_public())
