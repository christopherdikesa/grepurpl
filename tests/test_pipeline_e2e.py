"""Whole flow on a real PostgreSQL: API upload -> queue -> worker -> report.

The static analyzers are stubbed (their own tests use the real binaries); everything
else is real: HTTP layer, quota, upload storage, ZIP extraction, inventory, scoring,
SQL state machine, tenant isolation and upload cleanup.
"""

from __future__ import annotations

import io
import os
import zipfile
from collections.abc import Iterator
from pathlib import Path
from uuid import uuid4

import pytest

psycopg = pytest.importorskip("psycopg")
from fastapi.testclient import TestClient  # noqa: E402
from psycopg.conninfo import make_conninfo  # noqa: E402
from test_storage_postgres import MIGRATIONS  # noqa: E402

import cerbere_flow.audit as audit  # noqa: E402
from cerbere_flow.api import create_app  # noqa: E402
from cerbere_flow.engines import EngineResult  # noqa: E402
from cerbere_flow.storage import PostgresAuditStore  # noqa: E402
from cerbere_flow.worker import process_next_job  # noqa: E402

BASE_DSN = os.environ.get("CERBERE_TEST_DSN", "")
pytestmark = pytest.mark.skipif(not BASE_DSN, reason="CERBERE_TEST_DSN is not set")


@pytest.fixture
def store() -> Iterator[PostgresAuditStore]:
    schema = "e2e_" + uuid4().hex[:10]
    with psycopg.connect(BASE_DSN, autocommit=True) as admin:
        admin.execute(f"CREATE SCHEMA {schema}")  # type: ignore[arg-type]
    dsn = make_conninfo(BASE_DSN, options=f"-c search_path={schema}")
    with psycopg.connect(dsn, autocommit=True) as connection:
        for migration in sorted(MIGRATIONS.glob("*.sql")):
            connection.execute(migration.read_text(encoding="utf-8"))  # type: ignore[arg-type]
    yield PostgresAuditStore(dsn)
    with psycopg.connect(BASE_DSN, autocommit=True) as admin:
        admin.execute(f"DROP SCHEMA {schema} CASCADE")  # type: ignore[arg-type]


def make_zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        bundle.writestr("app/main.py", "import sqlite3\nprint('hello')\n")
        bundle.writestr("requirements.txt", "requests==2.19.0\n")
    return buffer.getvalue()


def client_for(store: PostgresAuditStore, uploads: Path, actor: str) -> TestClient:
    return TestClient(create_app(store, actor_dependency=lambda: actor, upload_dir=uploads))


def test_upload_queue_worker_report(store, tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(
        audit, "run_semgrep", lambda *a, **k: EngineResult("semgrep", "1", "success", ())
    )
    rules = tmp_path / "rules.yml"
    rules.write_text("rules: []\n", encoding="utf-8")
    uploads = tmp_path / "uploads"
    alice, mallory = client_for(store, uploads, "alice"), client_for(store, uploads, "mallory")

    submitted = alice.post(
        "/v1/audits/zip?name=app.zip&engines=semgrep",
        content=make_zip(),
        headers={"content-type": "application/zip"},
    )
    assert submitted.status_code == 202
    audit_id = submitted.json()["audit_id"]
    assert list(uploads.iterdir()) == []  # the archive now lives in the database

    # Before the worker runs: queued, no report.
    assert alice.get(f"/v1/audits/{audit_id}").status_code == 202

    assert process_next_job(store, rules_path=rules) is True
    assert process_next_job(store, rules_path=rules) is False  # queue drained
    assert list(uploads.iterdir()) == []  # customer upload deleted after the job

    report = alice.get(f"/v1/audits/{audit_id}")
    assert report.status_code == 200
    body = report.json()
    assert body["source_kind"] == "zip" and body["commit_sha"].startswith("sha256:")
    assert body["inventory"]["languages"]
    assert alice.get(f"/v1/audits/{audit_id}/findings").json()["findings"] == []
    assert alice.get("/v1/audits").json()["audits"][0]["status"] == "completed"

    # Another tenant sees nothing at all.
    assert mallory.get(f"/v1/audits/{audit_id}").status_code == 404
    assert mallory.get(f"/v1/audits/{audit_id}/findings").status_code == 404
    assert mallory.get("/v1/audits").json()["audits"] == []


def test_a_corrupt_upload_fails_cleanly_without_leaking_details(store, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    rules = tmp_path / "rules.yml"
    rules.write_text("rules: []\n", encoding="utf-8")
    uploads = tmp_path / "uploads"
    client = client_for(store, uploads, "alice")
    # Starts like a ZIP (passes the magic-byte check) but is not a valid archive.
    submitted = client.post(
        "/v1/audits/zip", content=b"PK\x03\x04garbage", headers={"content-type": "application/zip"}
    )
    audit_id = submitted.json()["audit_id"]
    assert process_next_job(store, rules_path=rules) is True
    state = client.get(f"/v1/audits/{audit_id}")
    assert state.status_code == 200
    assert state.json()["status"] == "failed"
    assert state.json()["error"] == "File is not a valid ZIP archive"
    assert str(tmp_path) not in state.text  # no server paths in the response
    assert list(uploads.iterdir()) == []


def test_quota_applies_across_the_http_layer(store, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    client = TestClient(create_app(store, actor_dependency=lambda: "alice", max_active_jobs=2))
    url = {"repository_url": "https://github.com/octo/demo"}
    assert [client.post("/v1/audits", json=url).status_code for _ in range(3)] == [202, 202, 429]
