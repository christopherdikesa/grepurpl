from __future__ import annotations

import base64
import json
from pathlib import Path

import httpx
import pytest
from test_remediate import RULES, fake_audit_factory

from cerbere_flow.pullrequest import open_pull_request
from cerbere_flow.remediate import RemediationOutcome, remediate_directory
from cerbere_flow.repository import GitHubRepository

REPO = GitHubRepository("octo", "demo")
OLD = "requests==2.19.0\n"


def make_outcome(tmp_path: Path) -> RemediationOutcome:
    source = tmp_path / "src"
    source.mkdir()
    (source / "requirements.txt").write_text(OLD, encoding="utf-8")
    return remediate_directory(source, rules_path=RULES, audit_fn=fake_audit_factory())


class FakeGitHub:
    def __init__(
        self, *, remote: str = OLD, branch_exists: bool = False, existing_pull: bool = False
    ) -> None:
        self.remote, self.branch_exists, self.existing_pull = remote, branch_exists, existing_pull
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path, method = request.url.path, request.method
        if method == "GET" and path == "/repos/octo/demo":
            return httpx.Response(200, json={"default_branch": "main"})
        if method == "GET" and path == "/repos/octo/demo/git/ref/heads/main":
            return httpx.Response(200, json={"object": {"sha": "b" * 40}})
        if method == "POST" and path == "/repos/octo/demo/git/refs":
            return httpx.Response(422 if self.branch_exists else 201, json={})
        if method == "GET" and path.startswith("/repos/octo/demo/git/ref/heads/cerbere/"):
            return httpx.Response(200, json={"ref": "refs/heads/cerbere/fix-dependencies"})
        if method == "GET" and path == "/repos/octo/demo/contents/requirements.txt":
            content = base64.b64encode(self.remote.encode()).decode()
            return httpx.Response(200, json={"content": content, "sha": "f" * 40})
        if method == "PUT" and path == "/repos/octo/demo/contents/requirements.txt":
            return httpx.Response(200, json={})
        if method == "GET" and path == "/repos/octo/demo/pulls":
            pulls = (
                [{"html_url": "https://github.com/octo/demo/pull/7", "number": 7}]
                if self.existing_pull else []
            )
            return httpx.Response(200, json=pulls)
        if method == "POST" and path == "/repos/octo/demo/pulls":
            return httpx.Response(
                201, json={"html_url": "https://github.com/octo/demo/pull/7", "number": 7}
            )
        return httpx.Response(500)

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self))


def test_happy_path_opens_a_draft_pr_on_a_new_branch(tmp_path: Path) -> None:
    github = FakeGitHub()
    with github.client() as client:
        result = open_pull_request(REPO, make_outcome(tmp_path), token="tok", client=client)
    assert result.number == 7 and result.branch.startswith("cerbere/fix-dependencies-")

    writes = [r for r in github.requests if r.method in ("PUT", "POST")]
    put = next(r for r in writes if r.method == "PUT")
    body = json.loads(put.content)
    assert body["branch"] == result.branch != "main"  # never writes to the base branch
    assert base64.b64decode(body["content"]).decode() == "requests==2.20.0\n"
    assert body["sha"] == "f" * 40
    pull = json.loads(next(r for r in writes if r.url.path.endswith("/pulls")).content)
    assert pull["draft"] is True and pull["base"] == "main" and pull["head"] == result.branch
    assert all(r.url.host == "api.github.com" for r in github.requests)
    assert all(r.headers["authorization"] == "Bearer tok" for r in github.requests)
    # nothing was ever merged
    assert not any(r.url.path.endswith("/merge") for r in github.requests)


def test_refuses_an_unverified_remediation(tmp_path: Path) -> None:
    source = tmp_path / "s"
    source.mkdir()
    (source / "requirements.txt").write_text("pyyaml==5.3\n", encoding="utf-8")
    outcome = remediate_directory(source, rules_path=RULES, audit_fn=fake_audit_factory())
    github = FakeGitHub()
    with github.client() as client, pytest.raises(ValueError, match="unverified"):
        open_pull_request(REPO, outcome, token="tok", client=client)
    assert github.requests == []  # not a single call


def test_aborts_when_the_file_changed_since_the_audit(tmp_path: Path) -> None:
    github = FakeGitHub(remote="requests==2.19.0\nnew-dep==1.0\n")
    with github.client() as client, pytest.raises(RuntimeError, match="changed on main"):
        open_pull_request(REPO, make_outcome(tmp_path), token="tok", client=client)
    assert not any(r.method == "PUT" for r in github.requests)
    assert not any(r.url.path.endswith("/pulls") for r in github.requests)


def test_existing_branch_is_resumed_after_an_interrupted_attempt(tmp_path: Path) -> None:
    github = FakeGitHub(branch_exists=True)
    with github.client() as client:
        result = open_pull_request(REPO, make_outcome(tmp_path), token="tok", client=client)
    assert result.number == 7
    assert any(r.method == "PUT" for r in github.requests)
    assert any(r.method == "POST" and r.url.path.endswith("/pulls") for r in github.requests)


def test_existing_draft_pr_is_returned_without_creating_a_duplicate(tmp_path: Path) -> None:
    github = FakeGitHub(branch_exists=True, existing_pull=True)
    with github.client() as client:
        result = open_pull_request(REPO, make_outcome(tmp_path), token="tok", client=client)
    assert result.url == "https://github.com/octo/demo/pull/7"
    assert result.number == 7
    assert not any(r.method == "POST" and r.url.path.endswith("/pulls") for r in github.requests)


def test_http_failures_become_clear_errors(tmp_path: Path) -> None:
    def forbidden(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403)

    with httpx.Client(transport=httpx.MockTransport(forbidden)) as client:
        with pytest.raises(RuntimeError, match="HTTP 403"):
            open_pull_request(REPO, make_outcome(tmp_path), token="tok", client=client)


def test_blank_token_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="token"):
        open_pull_request(REPO, make_outcome(tmp_path), token="  ")
