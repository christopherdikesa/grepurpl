import base64
from pathlib import Path

import httpx

from cerbere_flow.github import fetch_public_repository
from cerbere_flow.repository import GitHubRepository


def test_fetch_public_repository_snapshot(tmp_path: Path) -> None:
    content = b"print('hello')\n"
    blob_sha = "b" * 40
    commit_sha = "a" * 40

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/repos/octo/demo":
            return httpx.Response(
                200,
                json={
                    "private": False,
                    "disabled": False,
                    "default_branch": "main",
                },
            )
        if path == "/repos/octo/demo/commits/main":
            return httpx.Response(200, json={"sha": commit_sha})
        if path == f"/repos/octo/demo/git/trees/{commit_sha}":
            return httpx.Response(200, json={
                "truncated": False,
                "tree": [{"path": "app.py", "type": "blob", "size": len(content), "sha": blob_sha}],
            })
        if path == f"/repos/octo/demo/git/blobs/{blob_sha}":
            encoded = base64.b64encode(content).decode()
            return httpx.Response(200, json={"encoding": "base64", "content": encoded})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = fetch_public_repository(
            GitHubRepository("octo", "demo"), tmp_path / "repo", client=client
        )

    assert result.commit_sha == commit_sha
    assert result.files_written == 1
    assert (tmp_path / "repo" / "app.py").read_bytes() == content


def test_truncated_tree_is_rejected(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/repos/octo/demo":
            return httpx.Response(200, json={"private": False, "default_branch": "main"})
        if path == "/repos/octo/demo/commits/main":
            return httpx.Response(200, json={"sha": "a" * 40})
        return httpx.Response(200, json={"truncated": True, "tree": []})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        import pytest

        with pytest.raises(ValueError, match="truncated"):
            fetch_public_repository(
                GitHubRepository("octo", "demo"), tmp_path / "repo", client=client
            )


def test_http_errors_become_runtime_errors_with_a_hint(tmp_path: Path) -> None:
    import pytest

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, headers={"x-ratelimit-remaining": "0"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(RuntimeError, match="GITHUB_TOKEN"):
            fetch_public_repository(
                GitHubRepository("octo", "demo"), tmp_path / "repo", client=client
            )


def test_redirect_is_reported_as_renamed_repository(tmp_path: Path) -> None:
    import pytest

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(301, headers={"location": "https://api.github.com/x"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(RuntimeError, match="renamed"):
            fetch_public_repository(
                GitHubRepository("octo", "demo"), tmp_path / "repo", client=client
            )
