from __future__ import annotations

import json
import os
import stat
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

from cerbere_flow.api import create_app
from cerbere_flow.jobs import QuotaExceeded

ZIP_BYTES = b"PK\x03\x04" + b"\x00" * 64


class JobStoreFake:
    def __init__(self) -> None:
        self.jobs: list[dict[str, Any]] = []
        self.reports: dict[UUID, dict[str, Any]] = {}
        self.states: dict[UUID, dict[str, Any]] = {}
        self.audits: list[dict[str, Any]] = []
        self.active = 0
        self.quota_on_create = False

    def get_claim(self, actor_id: str, kind: str, target: str) -> dict[str, Any]:
        return {"token": "test-token", "verified_at": "2026-12-28T00:00:00Z"}

    def get_report(self, audit_id: UUID, *, actor_id: str) -> dict[str, Any] | None:
        return self.reports.get(audit_id)

    def get_state(self, audit_id: UUID, *, actor_id: str) -> dict[str, Any] | None:
        return self.states.get(audit_id)

    def list_findings(self, audit_id: UUID, *, actor_id: str) -> list[dict[str, Any]] | None:
        return []

    def list_audits(
        self, *, actor_id: str, limit: int = 20, before: datetime | None = None
    ) -> list[dict[str, Any]]:
        return self.audits[:limit]

    def active_job_count(self, *, actor_id: str) -> int:
        return self.active

    def create_job(self, **kwargs: Any) -> UUID:
        if self.quota_on_create:
            raise QuotaExceeded
        self.jobs.append(kwargs)
        return uuid4()


def make_client(
    store: JobStoreFake, tmp_path: Path | None = None, **kwargs: Any
) -> TestClient:
    app = create_app(
        store,  # type: ignore[arg-type]
        actor_dependency=lambda: "tenant-a",
        upload_dir=tmp_path,
        **kwargs,
    )
    return TestClient(app)


def test_submitting_a_public_repository_queues_a_job() -> None:
    store = JobStoreFake()
    response = make_client(store).post(
        "/v1/audits",
        json={"repository_url": "https://github.com/octo/demo.git", "engines": ["semgrep"]},
    )
    assert response.status_code == 202
    assert response.json()["status"] == "queued"
    assert response.headers["location"].startswith("/v1/audits/")
    job = store.jobs[0]
    assert job["actor_id"] == "tenant-a"  # taken from the verified identity only
    assert job["repository"] == "octo/demo"
    assert job["source_ref"] == "https://github.com/octo/demo"
    assert job["engines"] == ("semgrep",)


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/octo/demo",
        "https://github.com.evil.test/octo/demo",
        "https://evil.test/octo/demo",
        "https://user:pw@github.com/octo/demo",
        "https://github.com/octo/demo?x=1",
        "https://github.com/octo",
        "file:///etc/passwd",
        "https://169.254.169.254/latest/meta-data",
    ],
)
def test_non_github_or_unsafe_urls_are_rejected_before_queueing(url: str) -> None:
    store = JobStoreFake()
    response = make_client(store).post("/v1/audits", json={"repository_url": url})
    assert response.status_code == 422
    assert store.jobs == []


def test_unknown_engine_is_rejected() -> None:
    store = JobStoreFake()
    response = make_client(store).post(
        "/v1/audits",
        json={"repository_url": "https://github.com/octo/demo", "engines": ["nmap"]},
    )
    assert response.status_code == 422
    assert store.jobs == []


def test_quota_exceeded_returns_429_with_retry_after() -> None:
    store = JobStoreFake()
    store.quota_on_create = True
    response = make_client(store).post(
        "/v1/audits", json={"repository_url": "https://github.com/octo/demo"}
    )
    assert response.status_code == 429
    assert response.headers["retry-after"] == "60"


def test_submission_requires_authentication_by_default() -> None:
    store = JobStoreFake()
    client = TestClient(create_app(store))  # type: ignore[arg-type]
    response = client.post("/v1/audits", json={"repository_url": "https://github.com/a/b"})
    assert response.status_code == 401
    assert store.jobs == []


def test_comprehensive_audit_queues_repository_and_domain_together() -> None:
    store = JobStoreFake()
    response = make_client(store).post(
        "/v1/comprehensive-audits",
        json={
            "repository_url": "https://github.com/octo/demo",
            "domain_url": "https://www.acme.com",
            "authorization_confirmed": True,
            "engines": ["semgrep", "hardening"],
        },
    )
    assert response.status_code == 202
    job = store.jobs[0]
    assert job["source_kind"] == "github_domain"
    assert job["repository"] == "octo/demo"
    targets = json.loads(job["source_ref"])
    assert targets == {
        "repository_url": "https://github.com/octo/demo",
        "domain_url": "https://www.acme.com/",
    }
    assert job["engines"] == ("semgrep", "hardening")


# ------------------------------------------------------------------- domain audit


def test_domain_audit_requires_authorization_attestation() -> None:
    store = JobStoreFake()
    response = make_client(store).post("/v1/domain-audits", json={"domain_url": "acme.com"})
    assert response.status_code == 403
    assert store.jobs == []


def test_domain_audit_queues_a_public_domain() -> None:
    store = JobStoreFake()
    response = make_client(store).post(
        "/v1/domain-audits",
        json={"domain_url": "acme.com", "authorization_confirmed": True},
    )
    assert response.status_code == 202
    assert store.jobs[0]["source_kind"] == "domain"
    assert store.jobs[0]["repository"] == "acme.com"
    assert store.jobs[0]["source_ref"] == "https://acme.com/"


def test_domain_audit_rejects_private_and_custom_port_targets() -> None:
    store = JobStoreFake()
    for target in ("http://127.0.0.1", "https://localhost", "https://acme.com:8443"):
        response = make_client(store).post(
            "/v1/domain-audits",
            json={"domain_url": target, "authorization_confirmed": True},
        )
        assert response.status_code == 422
    assert store.jobs == []


# ------------------------------------------------------------------- zip upload


def test_zip_upload_is_stored_privately_and_queued(tmp_path: Path) -> None:
    store = JobStoreFake()
    response = make_client(store, tmp_path).post(
        "/v1/audits/zip?name=my app/../x.zip&engines=semgrep,gitleaks",
        content=ZIP_BYTES,
        headers={"content-type": "application/zip"},
    )
    assert response.status_code == 202
    job = store.jobs[0]
    stored = Path(job["upload_path"])
    assert stored.read_bytes() == ZIP_BYTES
    assert stat.S_IMODE(stored.stat().st_mode) == 0o600
    assert stored.parent == tmp_path
    assert "/" not in job["repository"] and " " not in job["repository"]  # sanitised
    assert job["engines"] == ("semgrep", "gitleaks")


def test_non_zip_payload_is_rejected_and_removed(tmp_path: Path) -> None:
    store = JobStoreFake()
    response = make_client(store, tmp_path).post(
        "/v1/audits/zip",
        content=b"#!/bin/sh\nrm -rf /",
        headers={"content-type": "application/zip"},
    )
    assert response.status_code == 422
    assert store.jobs == []
    assert list(tmp_path.iterdir()) == []


def test_wrong_content_type_is_rejected(tmp_path: Path) -> None:
    response = make_client(JobStoreFake(), tmp_path).post(
        "/v1/audits/zip", content=ZIP_BYTES, headers={"content-type": "text/html"}
    )
    assert response.status_code == 415


def test_declared_oversize_is_rejected_before_reading(tmp_path: Path) -> None:
    store = JobStoreFake()
    response = make_client(store, tmp_path, max_upload_bytes=100).post(
        "/v1/audits/zip", content=ZIP_BYTES + b"x" * 200,
        headers={"content-type": "application/zip"},
    )
    assert response.status_code == 413
    assert list(tmp_path.iterdir()) == []


def test_streamed_oversize_without_content_length_is_cut_off(tmp_path: Path) -> None:
    store = JobStoreFake()

    def chunks():
        yield ZIP_BYTES
        for _ in range(10):
            yield b"x" * 50

    response = make_client(store, tmp_path, max_upload_bytes=200).post(
        "/v1/audits/zip", content=chunks(), headers={"content-type": "application/zip"}
    )
    assert response.status_code == 413
    assert store.jobs == []
    assert list(tmp_path.iterdir()) == []


def test_over_quota_upload_is_refused_early_and_leaves_no_file(tmp_path: Path) -> None:
    store = JobStoreFake()
    store.active = 5
    response = make_client(store, tmp_path).post(
        "/v1/audits/zip", content=ZIP_BYTES, headers={"content-type": "application/zip"}
    )
    assert response.status_code == 429
    assert list(tmp_path.iterdir()) == []


def test_quota_race_at_insert_removes_the_upload(tmp_path: Path) -> None:
    store = JobStoreFake()
    store.quota_on_create = True
    response = make_client(store, tmp_path).post(
        "/v1/audits/zip", content=ZIP_BYTES, headers={"content-type": "application/zip"}
    )
    assert response.status_code == 429
    assert list(tmp_path.iterdir()) == []


def test_upload_is_disabled_without_an_upload_dir() -> None:
    response = make_client(JobStoreFake(), None).post(
        "/v1/audits/zip", content=ZIP_BYTES, headers={"content-type": "application/zip"}
    )
    assert response.status_code == 501


# ----------------------------------------------------------------------- reads


def test_get_audit_reflects_the_job_lifecycle() -> None:
    store = JobStoreFake()
    client = make_client(store)
    queued, failed, done = uuid4(), uuid4(), uuid4()
    store.states[queued] = {"audit_id": str(queued), "status": "queued"}
    store.states[failed] = {"audit_id": str(failed), "status": "failed", "error": "boom"}
    store.reports[done] = {"repository": "octo/demo"}

    assert client.get(f"/v1/audits/{queued}").status_code == 202
    failed_response = client.get(f"/v1/audits/{failed}")
    assert failed_response.status_code == 200
    assert failed_response.json()["error"] == "boom"
    assert client.get(f"/v1/audits/{done}").json() == {"repository": "octo/demo"}
    assert client.get(f"/v1/audits/{uuid4()}").status_code == 404


def test_list_audits_returns_a_cursor_only_when_the_page_is_full() -> None:
    store = JobStoreFake()
    store.audits = [
        {"audit_id": str(i), "created_at": f"2026-12-0{i}T00:00:00+00:00"} for i in (3, 2, 1)
    ]
    client = make_client(store)
    full = client.get("/v1/audits?limit=3").json()
    assert full["next_before"] == "2026-12-01T00:00:00+00:00"
    assert client.get("/v1/audits?limit=10").json()["next_before"] is None
    assert client.get("/v1/audits?limit=0").status_code == 422
    assert client.get("/v1/audits?limit=101").status_code == 422


def test_wildcard_cors_is_refused_and_listed_origins_are_allowed() -> None:
    with pytest.raises(ValueError, match="Wildcard"):
        create_app(JobStoreFake(), cors_origins=["*"])  # type: ignore[arg-type]
    client = make_client(JobStoreFake(), cors_origins=["https://app.example.test"])
    ok = client.options(
        "/v1/audits",
        headers={"origin": "https://app.example.test", "access-control-request-method": "POST"},
    )
    assert ok.headers.get("access-control-allow-origin") == "https://app.example.test"
    bad = client.options(
        "/v1/audits",
        headers={"origin": "https://evil.test", "access-control-request-method": "POST"},
    )
    assert "access-control-allow-origin" not in bad.headers


def test_upload_dir_permissions_do_not_leak_via_umask(tmp_path: Path) -> None:
    old = os.umask(0)
    try:
        store = JobStoreFake()
        make_client(store, tmp_path).post(
            "/v1/audits/zip", content=ZIP_BYTES, headers={"content-type": "application/zip"}
        )
        assert stat.S_IMODE(Path(store.jobs[0]["upload_path"]).stat().st_mode) == 0o600
    finally:
        os.umask(old)


def test_domain_audit_requires_verified_ownership_even_with_consent() -> None:
    store = JobStoreFake()
    store.get_claim = lambda *args: None  # type: ignore[method-assign]
    response = make_client(store).post(
        "/v1/domain-audits",
        json={"domain_url": "https://acme.com", "authorization_confirmed": True},
    )
    assert response.status_code == 403
    assert store.jobs == []


def test_comprehensive_audit_requires_verified_domain_ownership() -> None:
    store = JobStoreFake()
    store.get_claim = lambda *args: None  # type: ignore[method-assign]
    response = make_client(store).post(
        "/v1/comprehensive-audits",
        json={
            "repository_url": "https://github.com/octo/demo",
            "domain_url": "https://acme.com",
            "authorization_confirmed": True,
        },
    )
    assert response.status_code == 403
    assert store.jobs == []
