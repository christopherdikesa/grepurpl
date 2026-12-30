"""Repository access: who can connect, list, scan and open pull requests."""
from __future__ import annotations

import os
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import FastAPI, Header
from fastapi.testclient import TestClient

from cerbere_flow import api_github
from cerbere_flow.dispatch import workflow_for
from cerbere_flow.github_app import GitHubAppConfig, list_user_repositories
from cerbere_flow.github_installation_store import GitHubInstallationStore

CONFIG = GitHubAppConfig("1", "key", "grepurpl", "client", "secret")
AUDIT = uuid4()


class Store:
    def __init__(self) -> None:
        self.states: dict[str, tuple[str, UUID | None]] = {}
        self.repos: dict[str, list[dict[str, Any]]] = {}

    def create_state(self, state_hash: str, actor_id: str, audit_id: UUID | None) -> None:
        self.states[state_hash] = (actor_id, audit_id)

    def consume_state(self, state_hash: str, actor_id: str) -> dict[str, Any] | None:
        if self.states.get(state_hash, ("", None))[0] != actor_id:
            return None
        return {"audit_id": self.states.pop(state_hash)[1]}

    def consume_state_for_callback(self, state_hash: str) -> dict[str, Any] | None:
        pending = self.states.pop(state_hash, None)
        return None if pending is None else {"actor_id": pending[0], "audit_id": pending[1]}

    def merge_installation_repositories(
        self, actor_id: str, installation_id: int, repositories: list[dict[str, Any]]
    ) -> None:
        current = [r for r in self.repos.get(actor_id, []) if r["installation_id"] != installation_id]
        self.repos[actor_id] = current + repositories

    def replace_repositories(self, actor_id: str, repositories: list[dict[str, Any]]) -> None:
        self.repos[actor_id] = repositories

    def list_repositories(self, actor_id: str) -> list[dict[str, Any]]:
        return self.repos.get(actor_id, [])

    def find_repository(self, actor_id: str, full_name: str) -> dict[str, Any] | None:
        return next((r for r in self.list_repositories(actor_id) if r["full_name"] == full_name),
                    None)


class Jobs:
    def enqueue(self, **_: Any) -> dict[str, str]:
        return {"job_id": "job", "status": "queued"}


class Audits:
    def get_remediation_source(self, audit_id: UUID, *, actor_id: str) -> dict[str, Any]:
        return {"source_kind": "github", "source_ref": "https://github.com/octo/demo"}


def make(store: Store) -> TestClient:
    def actor(x_user: str = Header()) -> str:
        return x_user

    app = FastAPI()
    api_github.register_github_routes(
        app, actor, config=CONFIG, installations=store, jobs=Jobs(), audits=Audits(),
        env={"GREPURPL_FRONTEND_URL": "https://app.example"},
    )
    return TestClient(app)


def repo(can_push: bool = True) -> dict[str, Any]:
    return {"installation_id": 5, "full_name": "octo/demo", "private": True,
            "default_branch": "main", "can_push": can_push}


def test_pull_request_needs_proven_access(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api_github, "get_repository_installation", lambda *_: {"id": 5})
    store = Store()
    api = make(store)
    url = f"/v1/audits/{AUDIT}/remediation/pr"
    # The App being installed on the repository is not enough for a stranger.
    response = api.post(url, headers={"x-user": "stranger"})
    assert response.status_code == 409
    assert "login/oauth/authorize" in response.json()["detail"]["install_url"]
    store.repos["reader"] = [repo(can_push=False)]
    assert api.post(url, headers={"x-user": "reader"}).status_code == 403
    store.repos["owner"] = [repo()]
    assert api.post(url, headers={"x-user": "owner"}).json()["status"] == "queued"


def test_only_the_starting_user_can_complete(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api_github, "list_user_repositories", lambda *_: [repo()])
    store = Store()
    api = make(store)
    link = api.post("/v1/github/connect", json={"mode": "install"},
                    headers={"x-user": "attacker"}).json()["url"]
    body = {"code": "c", "state": link.split("state=")[1]}
    assert api.post("/v1/github/complete", json=body, headers={"x-user": "victim"}
                    ).status_code == 400
    assert api.post("/v1/github/complete", json=body, headers={"x-user": "attacker"}
                    ).json()["repositories"] == 1
    assert "victim" not in store.repos


def test_github_status_reports_installation_state(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api_github, "installation_is_active", lambda *_args, **_kwargs: True)
    store = Store()
    store.repos["owner"] = [repo()]
    response = make(store).get("/v1/github", headers={"x-user": "owner"})
    assert response.status_code == 200
    assert response.json()["installed"] is True
    assert response.json()["installation_count"] == 1
    assert response.json()["uninstall_url"] == "https://github.com/settings/installations"
    assert response.json()["repositories"][0]["full_name"] == "octo/demo"


def test_github_status_clears_uninstalled_app_repositories(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(api_github, "installation_is_active", lambda *_args, **_kwargs: False)
    store = Store()
    store.repos["owner"] = [repo()]
    response = make(store).get("/v1/github", headers={"x-user": "owner"})
    assert response.status_code == 200
    assert response.json()["installed"] is False
    assert response.json()["repositories"] == []
    assert store.repos["owner"] == []


def test_github_activity_returns_pull_requests_and_workflow_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = Store()
    store.repos["owner"] = [repo()]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/pulls"):
            return httpx.Response(200, json=[{
                "number": 12, "title": "Fix dependency", "html_url": "https://github.com/octo/demo/pull/12",
                "state": "open", "draft": True, "updated_at": "2026-12-30T12:00:00Z",
                "head": {"sha": "abc123"},
            }])
        if request.url.path.endswith("/actions/runs"):
            return httpx.Response(200, json={"workflow_runs": [{
                "id": 99, "name": "CI", "display_title": "Run tests",
                "html_url": "https://github.com/octo/demo/actions/runs/99",
                "status": "completed", "conclusion": "success", "event": "pull_request",
                "updated_at": "2026-12-30T12:01:00Z", "head_branch": "fix/dependency",
            }]})
        return httpx.Response(404, json={"message": "Not Found"})

    api = make(store)
    client = httpx.Client(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(
        api_github, "check_installation_repository",
        lambda *_args, **_kwargs: {"_installation_token": "app-token"},
    )
    monkeypatch.setattr(api_github.httpx, "Client", lambda *_args, **_kwargs: client)
    response = api.get(
        "/v1/github/activity?repository_name=octo%2Fdemo", headers={"x-user": "owner"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["pull_requests"][0]["number"] == 12
    assert body["workflow_runs"][0]["conclusion"] == "success"
    assert body["ci_available"] is True


def test_callback_only_redirects_to_the_dashboard() -> None:
    response = make(Store()).get("/v1/github/app/callback?code=c&state=s", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"].startswith("https://app.example/dashboard?v=github")


def test_installation_setup_callback_links_installation_to_starting_user(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from urllib.parse import parse_qs, urlsplit

    store = Store()
    api = make(store)
    install_url = api.post(
        "/v1/github/connect", json={"mode": "install"}, headers={"x-user": "owner"}
    ).json()["url"]
    state = parse_qs(urlsplit(install_url).query)["state"][0]
    monkeypatch.setattr(
        api_github, "get_installation",
        lambda _config, installation_id: {
            "id": installation_id, "account": {"login": "owner"},
        },
    )
    monkeypatch.setattr(
        api_github, "list_installation_repositories",
        lambda _config, installation_id: [repo()],
    )
    response = api.get(
        f"/v1/github/app/callback?installation_id=5&setup_action=install&state={state}",
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert "gh_install=success" in response.headers["location"]
    assert store.repos["owner"][0]["full_name"] == "octo/demo"
    assert store.consume_state_for_callback(__import__("hashlib").sha256(state.encode()).hexdigest()) is None


def test_lists_only_what_the_github_user_can_access() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("access_token"):
            return httpx.Response(200, json={"access_token": "user-token"})
        assert request.headers["authorization"] == "Bearer user-token"
        if path == "/user/installations":
            return httpx.Response(200, json={"installations": [{"id": 5}]})
        return httpx.Response(200, json={"repositories": [
            {"full_name": "octo/demo", "private": True, "permissions": {"push": True}}]})

    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        found = list_user_repositories(CONFIG, "code", client=http)
    assert [(r["full_name"], r["can_push"]) for r in found] == [("octo/demo", True)]


def test_queued_work_starts_the_matching_workflow() -> None:
    assert workflow_for("POST", f"/v1/audits/{AUDIT}/remediation/pr") == "remediation-worker.yml"
    assert workflow_for("POST", "/v1/audits") == "worker.yml"
    assert workflow_for("GET", "/v1/audits") is None


@pytest.mark.skipif(not os.environ.get("CERBERE_TEST_DSN"), reason="CERBERE_TEST_DSN is not set")
def test_store_against_postgres() -> None:
    import psycopg

    dsn = os.environ["CERBERE_TEST_DSN"]
    migration = "migrations/008_github_user_repositories.sql"
    with psycopg.connect(dsn, autocommit=True) as connection, open(migration) as sql:
        connection.execute(sql.read())  # type: ignore[arg-type]
    store = GitHubInstallationStore(dsn)
    actor, state = uuid4().hex, uuid4().hex * 2
    store.create_state(state, actor, None)
    assert store.consume_state(state, "someone-else") is None
    assert store.consume_state(state, actor) == {"audit_id": None}
    assert store.consume_state(state, actor) is None
    store.replace_repositories(actor, [repo()])
    found = store.find_repository(actor, "Octo/Demo")
    assert found is not None and found["installation_id"] == 5
    with psycopg.connect(dsn, autocommit=True) as connection:
        connection.execute(
            "UPDATE github_user_repositories SET synced_at = now() - interval '8 days' "
            "WHERE actor_id = %s", (actor,))
    assert store.find_repository(actor, "octo/demo") is None
    store.replace_repositories(actor, [])
