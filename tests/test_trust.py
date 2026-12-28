from datetime import UTC, datetime, timedelta

import httpx

from cerbere_flow import ownership
from cerbere_flow.api_trust import evaluate

NOW = datetime(2026, 12, 28, tzinfo=UTC)


def row(severity=None, status="success", age=0):
    findings = [{"severity": severity, "status": "accepted"}] if severity else []
    return {
        "kind": "domain",
        "engines": [],
        "finished_at": NOW - timedelta(days=age),
        "report": {"engines": [{"engine": "x", "status": status}], "findings": findings},
    }


def test_badge_states() -> None:
    def state(item):
        return evaluate(item, head=None, now=NOW)["state"]

    assert state(row()) == "clean"
    assert state(row("high")) == "open"  # accepted risk is still open
    assert state(row(status="timeout")) == "incomplete"
    assert state(row(age=31)) == "stale"


def test_dns_record_and_redirect(monkeypatch) -> None:
    monkeypatch.setattr(ownership, "_assert_public_dns", lambda host: None)

    def client(handler):
        return httpx.Client(transport=httpx.MockTransport(handler))

    answer = {"Answer": [{"type": 16, "data": '"grepurpl-verify=abc"'}]}
    dns = client(lambda r: httpx.Response(200, json=answer))
    assert ownership.check("domain", "acme.com", "abc", dns)
    redirect = client(lambda r: httpx.Response(302, headers={"location": "https://evil.com"}))
    assert not ownership.check("domain", "acme.com", "abc", redirect)


def test_rescan_confirmation_is_recorded() -> None:
    item = row()
    item["previous_report"] = {"findings": [{"severity": "high"}]}
    result = evaluate(item, head=None, now=NOW)
    assert result["state"] == "clean"
    assert result["rescan_confirmed"] is True
