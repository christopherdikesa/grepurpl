"""GitHub App connection, repository list and draft-PR remediation routes."""
from __future__ import annotations

import hashlib
import secrets
from collections.abc import Callable, Mapping
from typing import Any, Literal
from urllib.parse import quote, urlencode, urlsplit
from uuid import UUID

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field

from cerbere_flow.github_app import (
    GitHubAppConfig,
    authorize_url,
    check_installation_repository,
    get_repository_installation,
    installation_is_active,
    installation_url,
    list_installation_repositories,
    list_user_repositories,
    get_installation,
    public_check_result,
)
from cerbere_flow.jobs import QuotaExceeded
from cerbere_flow.repository import parse_public_github_url


class GitHubAppCheckRequest(BaseModel):
    repository_url: str = Field(min_length=1, max_length=2048)


class GitHubConnectRequest(BaseModel):
    mode: Literal["install", "authorize"] = "install"


class GitHubCompleteRequest(BaseModel):
    code: str = Field(min_length=1, max_length=256)
    state: str = Field(min_length=32, max_length=256)


def _hash(state: str) -> str:
    return hashlib.sha256(state.encode("utf-8")).hexdigest()


def register_github_routes(
    app: FastAPI,
    actor_dependency: Callable[..., str],
    *,
    config: GitHubAppConfig | None,
    installations: Any,
    jobs: Any,
    audits: Any,
    env: Mapping[str, str],
) -> None:
    def signed_in(actor_id: str = Depends(actor_dependency)) -> str:
        owner = actor_id.strip()
        if not owner:
            raise HTTPException(status_code=401, detail="Authentication required")
        return owner

    def configured() -> GitHubAppConfig:
        if config is None:
            raise HTTPException(status_code=503, detail="GitHub App is not configured")
        return config

    def connectable() -> GitHubAppConfig:
        app_config = configured()
        if not app_config.can_connect_users:
            raise HTTPException(
                status_code=503,
                detail="Set GITHUB_APP_CLIENT_ID and GITHUB_APP_CLIENT_SECRET on the API.",
            )
        return app_config

    def new_url(mode: str, actor_id: str, audit_id: UUID | None = None) -> str:
        app_config = configured()
        if mode == "authorize" and not app_config.can_connect_users:
            raise HTTPException(
                status_code=503,
                detail="Set GITHUB_APP_CLIENT_ID and GITHUB_APP_CLIENT_SECRET on the API.",
            )
        state = secrets.token_urlsafe(32)
        installations.create_state(_hash(state), actor_id, audit_id)
        build = installation_url if mode == "install" else authorize_url
        return build(app_config, state)

    @app.get("/v1/github")
    def github_status(actor_id: str = Depends(signed_in)) -> dict[str, object]:
        if config is None:
            return {
                "configured": False,
                "installed": False,
                "installation_count": 0,
                "repositories": [],
                "uninstall_url": None,
            }
        repositories = installations.list_repositories(actor_id)
        installation_ids = sorted({
            int(repo["installation_id"])
            for repo in repositories
            if repo.get("installation_id") is not None
        })
        active_ids: set[int] = set()
        try:
            active_ids = {
                installation_id for installation_id in installation_ids
                if installation_is_active(config, installation_id)
            }
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        if active_ids != set(installation_ids):
            repositories = [
                repo for repo in repositories
                if int(repo.get("installation_id") or 0) in active_ids
            ]
            installations.replace_repositories(actor_id, repositories)
        installation_ids = sorted(active_ids)
        return {
            "configured": True,
            "installed": bool(installation_ids),
            "installation_count": len(installation_ids),
            "repositories": repositories,
            "uninstall_url": (
                "https://github.com/settings/installations" if installation_ids else None
            ),
        }

    @app.get("/v1/github/activity")
    def github_activity(
        repository_name: str = Query(min_length=3, max_length=200),
        actor_id: str = Depends(signed_in),
    ) -> dict[str, object]:
        """Return recent PRs and Actions runs for one repository the user connected."""
        app_config = configured()
        try:
            repository = parse_public_github_url(f"https://github.com/{repository_name}")
            linked = installations.find_repository(actor_id, repository.full_name)
            if linked is None:
                raise HTTPException(status_code=404, detail="Connect this repository first.")
            access = check_installation_repository(
                app_config, repository.full_name, int(linked["installation_id"])
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

        headers = {
            "Authorization": f"Bearer {access['_installation_token']}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        base = (
            f"https://api.github.com/repos/{quote(repository.owner, safe='')}/"
            f"{quote(repository.name, safe='')}"
        )
        try:
            with httpx.Client(timeout=httpx.Timeout(15.0, connect=5.0)) as client:
                pull_response = client.get(
                    f"{base}/pulls",
                    headers=headers,
                    params={"state": "all", "sort": "updated", "direction": "desc", "per_page": 10},
                )
                if pull_response.status_code != 200:
                    raise RuntimeError(
                        f"GitHub could not list pull requests (HTTP {pull_response.status_code})"
                    )
                pull_payload = pull_response.json()
                pulls = [
                    {
                        "number": item.get("number"),
                        "title": item.get("title"),
                        "url": item.get("html_url"),
                        "state": item.get("state"),
                        "draft": bool(item.get("draft")),
                        "merged": bool(item.get("merged_at")),
                        "updated_at": item.get("updated_at"),
                        "head_sha": (item.get("head") or {}).get("sha"),
                    }
                    for item in pull_payload if isinstance(item, dict)
                ]

                runs_response = client.get(
                    f"{base}/actions/runs",
                    headers=headers,
                    params={"per_page": 10},
                )
                if runs_response.status_code == 200:
                    run_payload = runs_response.json()
                    workflow_runs = [
                        {
                            "id": item.get("id"),
                            "name": item.get("name"),
                            "display_title": item.get("display_title"),
                            "url": item.get("html_url"),
                            "status": item.get("status"),
                            "conclusion": item.get("conclusion"),
                            "event": item.get("event"),
                            "updated_at": item.get("updated_at"),
                            "head_branch": item.get("head_branch"),
                        }
                        for item in run_payload.get("workflow_runs", [])
                        if isinstance(item, dict)
                    ]
                    ci_available = True
                    ci_message = None
                elif runs_response.status_code in (403, 404):
                    workflow_runs = []
                    ci_available = False
                    ci_message = (
                        "Enable Actions: read in the GrePurpl GitHub App permissions, "
                        "then approve the updated permissions on GitHub."
                    )
                else:
                    workflow_runs = []
                    ci_available = False
                    ci_message = (
                        "GitHub Actions status is unavailable "
                        f"(HTTP {runs_response.status_code})."
                    )
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=502,
                detail=f"GitHub activity request failed ({exc.__class__.__name__})",
            ) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

        return {
            "repository": repository.full_name,
            "pull_requests": pulls,
            "workflow_runs": workflow_runs,
            "ci_available": ci_available,
            "ci_message": ci_message,
        }

    @app.post("/v1/github/connect")
    def github_connect(
        body: GitHubConnectRequest, actor_id: str = Depends(signed_in)
    ) -> dict[str, str]:
        return {"url": new_url(body.mode, actor_id)}

    @app.get("/v1/github/app/callback")
    def github_app_callback(
        installation_id: int | None = Query(default=None, gt=0),
        setup_action: str | None = Query(default=None, max_length=32),
        code: str | None = Query(default=None, max_length=256),
        state: str | None = Query(default=None, max_length=256),
    ) -> RedirectResponse:
        """Complete GitHub App installation callbacks and preserve the OAuth callback."""
        frontend = env.get("GREPURPL_FRONTEND_URL", "").strip().rstrip("/")
        parsed = urlsplit(frontend)
        if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1"}:
            raise HTTPException(status_code=503, detail="GREPURPL_FRONTEND_URL is not configured")

        query: dict[str, str] = {"v": "github"}
        if installation_id is not None:
            if config is None or not state:
                query.update({"gh_install": "error", "gh_error": "missing_state"})
            else:
                pending = installations.consume_state_for_callback(_hash(state))
                if pending is None:
                    query.update({"gh_install": "error", "gh_error": "state_expired"})
                else:
                    try:
                        # Never trust the callback's installation ID without checking its owner App.
                        installation = get_installation(config, installation_id)
                        repositories = list_installation_repositories(config, installation_id)
                        installations.merge_installation_repositories(
                            str(pending["actor_id"]), installation_id, repositories
                        )
                        query.update({
                            "gh_install": "success",
                            "gh_count": str(len(repositories)),
                            "gh_account": str((installation.get("account") or {}).get("login", "")),
                        })
                        if pending.get("audit_id"):
                            query["gh_audit"] = str(pending["audit_id"])
                    except (RuntimeError, ValueError, KeyError):
                        query.update({"gh_install": "error", "gh_error": "verification_failed"})
        elif code and state:
            # OAuth callback retained for users who explicitly choose Sync repositories.
            query.update({"gh_return": "1", "gh_code": code, "gh_state": state})
        else:
            query.update({"gh_install": "error", "gh_error": "missing_callback_parameters"})
        return RedirectResponse(f"{frontend}/dashboard?{urlencode(query)}", status_code=303)

    @app.post("/v1/github/complete")
    def github_complete(
        body: GitHubCompleteRequest, actor_id: str = Depends(signed_in)
    ) -> dict[str, object]:
        app_config = connectable()
        pending = installations.consume_state(_hash(body.state), actor_id)
        if pending is None:
            raise HTTPException(status_code=400, detail="This GitHub link expired. Connect again.")
        try:
            repositories = list_user_repositories(app_config, body.code)
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        installations.replace_repositories(actor_id, repositories)
        audit_id = pending.get("audit_id")
        return {
            "repositories": len(repositories),
            "audit_id": str(audit_id) if audit_id else None,
        }

    @app.post("/v1/github/app/check")
    def check_github_app(
        body: GitHubAppCheckRequest, actor_id: str = Depends(signed_in)
    ) -> dict[str, object]:
        app_config = configured()
        try:
            repository = parse_public_github_url(body.repository_url)
            linked = installations.find_repository(actor_id, repository.full_name)
            if linked is None:
                raise HTTPException(status_code=404, detail="Connect this repository first.")
            result = check_installation_repository(
                app_config, repository.full_name, int(linked["installation_id"])
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return public_check_result(result)

    @app.post("/v1/audits/{audit_id}/remediation/pr", status_code=202)
    def propose_remediation_pr(
        audit_id: UUID, actor_id: str = Depends(signed_in)
    ) -> dict[str, object]:
        """Queue verified remediation; the dedicated worker creates the draft PR."""
        app_config = configured()
        source = audits.get_remediation_source(audit_id, actor_id=actor_id)
        if source is None:
            raise HTTPException(status_code=404, detail="Completed audit not found")
        if source.get("source_kind") != "github" or not isinstance(source.get("source_ref"), str):
            raise HTTPException(
                status_code=422,
                detail="Automatic pull requests are available only for GitHub repository audits",
            )
        try:
            repository = parse_public_github_url(source["source_ref"])
            linked = installations.find_repository(actor_id, repository.full_name)
            if linked is None:
                installed = get_repository_installation(app_config, repository.full_name)
                mode = "install" if installed is None else "authorize"
                raise HTTPException(
                    status_code=409,
                    detail={
                        "code": "github_app_installation_required",
                        "message": (
                            "Connect GitHub and give GrePurpl access to "
                            f"{repository.full_name}, then retry."
                        ),
                        "install_url": new_url(mode, actor_id, audit_id),
                    },
                )
            if not linked["can_push"]:
                raise HTTPException(
                    status_code=403,
                    detail="You need write access to this repository to open a pull request.",
                )
            job = jobs.enqueue(audit_id=audit_id, actor_id=actor_id)
        except QuotaExceeded as exc:
            raise HTTPException(
                status_code=429, detail="You already have three active remediation jobs."
            ) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return {"job_id": job["job_id"], "status": job["status"]}

    @app.get("/v1/remediation/jobs/{job_id}")
    def get_remediation_job(
        job_id: UUID, actor_id: str = Depends(signed_in)
    ) -> dict[str, object]:
        """Return an actor-scoped remediation job status and its final result."""
        job = jobs.get(job_id, actor_id=actor_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Remediation job not found")
        return dict(job)
