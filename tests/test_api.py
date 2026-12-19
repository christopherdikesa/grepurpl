from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi.testclient import TestClient

from cerbere_flow.api import create_app

AUDIT_ID = UUID("00000000-0000-0000-0000-000000000001")


class FakeStore:
    def __init__(self) -> None:
        self.report: dict[str, Any] | None = {"repository": "owner/project"}
        self.findings: list[dict[str, Any]] | None = [{"finding_id": "f-1"}]
        self.actors: list[str] = []

    def get_report(self, audit_id: UUID, *, actor_id: str) -> dict[str, Any] | None:
        self.actors.append(actor_id)
        return self.report

    def list_findings(
        self, audit_id: UUID, *, actor_id: str
    ) -> list[dict[str, Any]] | None:
        self.actors.append(actor_id)
        return self.findings


def test_health_is_public() -> None:
    client = TestClient(create_app(FakeStore()))
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_audit_reads_require_authentication_by_default() -> None:
    client = TestClient(create_app(FakeStore()))
    response = client.get(f"/v1/audits/{AUDIT_ID}")
    assert response.status_code == 401


def test_audit_report_uses_authenticated_actor() -> None:
    store = FakeStore()
    client = TestClient(create_app(store, actor_dependency=lambda: "team-42"))
    response = client.get(f"/v1/audits/{AUDIT_ID}")
    assert response.status_code == 200
    assert response.json() == {"repository": "owner/project"}
    assert store.actors == ["team-42"]


def test_findings_are_scoped_to_authenticated_actor() -> None:
    store = FakeStore()
    client = TestClient(create_app(store, actor_dependency=lambda: "team-42"))
    response = client.get(f"/v1/audits/{AUDIT_ID}/findings")
    assert response.status_code == 200
    assert response.json() == {
        "audit_id": str(AUDIT_ID),
        "findings": [{"finding_id": "f-1"}],
    }
    assert store.actors == ["team-42"]


def test_unowned_audit_is_not_disclosed() -> None:
    store = FakeStore()
    store.report = None
    client = TestClient(create_app(store, actor_dependency=lambda: "another-team"))
    response = client.get(f"/v1/audits/{AUDIT_ID}")
    assert response.status_code == 404
    assert response.json()["detail"] == "Audit not found"


def test_invalid_authenticated_identity_is_rejected() -> None:
    client = TestClient(create_app(FakeStore(), actor_dependency=lambda: " "))
    response = client.get(f"/v1/audits/{AUDIT_ID}")
    assert response.status_code == 401


def test_invalid_audit_id_is_rejected() -> None:
    client = TestClient(create_app(FakeStore(), actor_dependency=lambda: "team-42"))
    response = client.get("/v1/audits/not-a-uuid")
    assert response.status_code == 422
