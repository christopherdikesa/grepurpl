"""Open a draft pull request with fixes derived from a completed audit, through GitHub.

Safety properties enforced here:
- refuses empty or unsafe remediation proposals;
- writes only to a deterministic ``cerbere/...`` branch, never to the base branch;
- aborts if a file changed on the base branch since it was audited;
- the PR is a draft and is never merged by Cerbere.

The token (a GitHub App installation token or a fine-grained token with ``contents:write``
and ``pull_requests:write`` on the target repository) is supplied by the caller and is only
sent to api.github.com; redirects are never followed.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

from cerbere_flow.remediate import RemediationOutcome, build_pull_request_body
from cerbere_flow.repository import GitHubRepository

API = "https://api.github.com"


@dataclass(frozen=True, slots=True)
class PullRequestResult:
    url: str
    number: int
    branch: str
    draft: bool = True


def _json(response: httpx.Response, what: str, *, ok: tuple[int, ...] = (200, 201)) -> Any:
    if response.status_code not in ok:
        try:
            reason = f": {response.json()['message']}"
        except (ValueError, KeyError, TypeError):
            reason = ""
        raise RuntimeError(
            f"GitHub API returned HTTP {response.status_code} while {what}{reason}"
        )
    return response.json()


def open_pull_request(
    repository: GitHubRepository,
    outcome: RemediationOutcome,
    *,
    token: str,
    base_branch: str | None = None,
    client: httpx.Client | None = None,
) -> PullRequestResult:
    if not outcome.ready_for_pr:
        raise ValueError(
            "Refusing to open a pull request for an unverified or inapplicable remediation"
        )
    if not token.strip():
        raise ValueError("A GitHub token is required")

    own = client is None
    session = client or httpx.Client(
        timeout=httpx.Timeout(20.0, connect=5.0), follow_redirects=False
    )
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    repo = f"{API}/repos/{repository.owner}/{repository.name}"
    try:
        base = (
            base_branch
            or _json(session.get(repo, headers=headers), "reading the repository")["default_branch"]
        )
        ref = _json(
            session.get(f"{repo}/git/ref/heads/{quote(base, safe='')}", headers=headers),
            "reading the base branch",
        )
        base_sha = ref["object"]["sha"]

        digest = hashlib.sha256(outcome.diff.encode()).hexdigest()[:8]
        branch = f"cerbere/fix-dependencies-{digest}"
        if branch == base:  # defensive: never write to the base branch
            raise RuntimeError("Refusing to write to the base branch")
        created = session.post(
            f"{repo}/git/refs",
            headers=headers,
            json={"ref": f"refs/heads/{branch}", "sha": base_sha},
        )
        branch_exists = created.status_code == 422
        if branch_exists:
            _json(
                session.get(
                    f"{repo}/git/ref/heads/{quote(branch, safe='/')}", headers=headers
                ),
                "checking the existing fix branch",
            )
        else:
            _json(created, "creating the fix branch")

        # Resume an interrupted attempt safely: a file may already contain the
        # proposed text on the deterministic branch, while other files may not.
        working_ref = branch if branch_exists else base
        for change in outcome.proposal.changes:
            path = quote(change.path)
            current = _json(
                session.get(
                    f"{repo}/contents/{path}", headers=headers, params={"ref": working_ref}
                ),
                f"reading {change.path}",
            )
            remote = base64.b64decode(current["content"]).decode("utf-8")
            if remote == change.new_text:
                continue
            if remote != change.old_text:
                raise RuntimeError(
                    f"{change.path} changed on {working_ref} since it was audited; re-run the audit"
                )
            _json(
                session.put(
                    f"{repo}/contents/{path}",
                    headers=headers,
                    json={
                        "message": "fix(security): upgrade vulnerable dependencies",
                        "content": base64.b64encode(change.new_text.encode()).decode(),
                        "sha": current["sha"],
                        "branch": branch,
                    },
                ),
                f"updating {change.path}",
            )

        existing_pulls = _json(
            session.get(
                f"{repo}/pulls",
                headers=headers,
                params={"head": f"{repository.owner}:{branch}", "base": base, "state": "open"},
            ),
            "checking for an existing pull request",
        )
        if isinstance(existing_pulls, list) and existing_pulls:
            existing_pull = existing_pulls[0]
            return PullRequestResult(
                url=existing_pull["html_url"],
                number=existing_pull["number"],
                branch=branch,
                draft=bool(existing_pull.get("draft", True)),
            )

        request = {
            "title": "fix(security): upgrade vulnerable dependencies",
            "head": branch,
            "base": base,
            "body": build_pull_request_body(outcome),
            "draft": True,
        }
        response = session.post(f"{repo}/pulls", headers=headers, json=request)
        # Some plans refuse drafts on private repositories. A normal PR is still never merged.
        if response.status_code == 422 and "draft pull requests are not supported" in (
            response.text.lower()
        ):
            request["draft"] = False
            response = session.post(f"{repo}/pulls", headers=headers, json=request)
        pull = _json(response, "opening the pull request")
        return PullRequestResult(
            url=pull["html_url"],
            number=pull["number"],
            branch=branch,
            draft=bool(request["draft"]),
        )
    except httpx.HTTPError as exc:
        raise RuntimeError(f"GitHub API request failed: {exc.__class__.__name__}") from exc
    finally:
        if own:
            session.close()
