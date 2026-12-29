"""Production ASGI entry point configured from environment variables.

    uvicorn --factory cerbere_flow.server:create_app_from_env

Required: CERBERE_DATABASE_URL, CERBERE_OIDC_ISSUER, CERBERE_OIDC_AUDIENCE,
CERBERE_OIDC_JWKS_URL. Optional: CERBERE_OIDC_TENANT_CLAIM (default tenant_id),
CERBERE_UPLOAD_DIR (enables ZIP upload), CERBERE_CORS_ORIGINS (comma-separated),
GREPURPL_IP_SALT (enables anonymous public scans), GREPURPL_TRUST_PROXY=1 and
GREPURPL_TRUSTED_PROXY_CIDRS (behind explicitly trusted proxies), and the
GitHub App settings GITHUB_APP_ID, GITHUB_APP_PRIVATE_KEY,
GITHUB_APP_SLUG, GREPURPL_FRONTEND_URL.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import secrets
import tempfile
from collections.abc import Mapping
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field

from cerbere_flow.api import create_app
from cerbere_flow.auth import create_oidc_actor_dependency
from cerbere_flow.github import fetch_public_repository
from cerbere_flow.github_app import (
    GitHubAppConfig,
    check_installation_repository,
    get_installation,
    get_repository_installation,
    installation_url,
    public_check_result,
)
from cerbere_flow.github_installation_store import GitHubInstallationStore
from cerbere_flow.platform_store import PostgresPlatformStore
from cerbere_flow.pullrequest import open_pull_request
from cerbere_flow.remediate import remediate_directory
from cerbere_flow.repository import GitHubRepository, parse_public_github_url


class GitHubAppCheckRequest(BaseModel):
    repository_url: str = Field(min_length=1, max_length=2048)


def _required(environ: Mapping[str, str], name: str) -> str:
    value = environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required environment variable {name}")
    return value


def _validate_production_env(env: Mapping[str, str]) -> None:
    """Reject known development defaults and unsafe proxy configuration in production."""
    if env.get("CERBERE_ENV", "").strip().lower() not in {"production", "prod"}:
        return
    database_url = _required(env, "CERBERE_DATABASE_URL")
    if (urlsplit(database_url).password or "").lower() in {
        "dev", "password", "postgres", "changeme", "development"
    }:
        raise RuntimeError("Production database credentials must not use a development password")

    for name in ("CERBERE_OIDC_ISSUER", "CERBERE_OIDC_JWKS_URL"):
        parsed = urlsplit(_required(env, name))
        if parsed.scheme != "https" or not parsed.hostname or parsed.hostname.endswith(".invalid"):
            raise RuntimeError(f"{name} must be a valid HTTPS endpoint in production")

    ip_salt = env.get("GREPURPL_IP_SALT", "").strip()
    if ip_salt and len(ip_salt) < 32:
        raise RuntimeError("GREPURPL_IP_SALT must contain at least 32 characters in production")

    if env.get("GREPURPL_TRUST_PROXY", "") == "1":
        cidrs = [part.strip() for part in env.get("GREPURPL_TRUSTED_PROXY_CIDRS", "").split(",")
                 if part.strip()]
        if not cidrs:
            raise RuntimeError(
                "GREPURPL_TRUSTED_PROXY_CIDRS is required when proxy trust is enabled"
            )
        try:
            for cidr in cidrs:
                ipaddress.ip_network(cidr, strict=False)
        except ValueError as exc:
            raise RuntimeError("GREPURPL_TRUSTED_PROXY_CIDRS contains an invalid network") from exc


def create_app_from_env(environ: Mapping[str, str] | None = None) -> FastAPI:
    env = os.environ if environ is None else environ
    _validate_production_env(env)
    actor_dependency = create_oidc_actor_dependency(
        issuer=_required(env, "CERBERE_OIDC_ISSUER"),
        audience=_required(env, "CERBERE_OIDC_AUDIENCE"),
        jwks_url=_required(env, "CERBERE_OIDC_JWKS_URL"),
        tenant_claim=env.get("CERBERE_OIDC_TENANT_CLAIM", "tenant_id"),
    )
    upload_value = env.get("CERBERE_UPLOAD_DIR", "").strip()
    upload_dir = Path(upload_value) if upload_value else None
    if upload_dir is not None:
        upload_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    origins = [o.strip() for o in env.get("CERBERE_CORS_ORIGINS", "").split(",") if o.strip()]
    platform_store = PostgresPlatformStore(_required(env, "CERBERE_DATABASE_URL"))
    app = create_app(
        platform_store,
        actor_dependency=actor_dependency,
        upload_dir=upload_dir,
        cors_origins=origins,
        public_ip_salt=env.get("GREPURPL_IP_SALT", "").strip() or None,
        trust_proxy=env.get("GREPURPL_TRUST_PROXY", "") == "1",
        trusted_proxy_cidrs=tuple(
            value.strip() for value in env.get("GREPURPL_TRUSTED_PROXY_CIDRS", "").split(",")
            if value.strip()
        ),
    )
    github_app_config = GitHubAppConfig.from_env(dict(env))
    app_store = platform_store
    github_installation_store = GitHubInstallationStore(_required(env, "CERBERE_DATABASE_URL"))

    @app.post("/v1/github/app/check")
    def check_github_app(
        body: GitHubAppCheckRequest,
        actor_id: str = Depends(actor_dependency),
    ) -> dict[str, object]:
        # The OIDC dependency establishes the caller identity; never accept actor IDs
        # from request data. Installation tokens remain inside this backend.
        if not actor_id.strip():
            raise HTTPException(status_code=401, detail="Authentication required")
        if github_app_config is None:
            raise HTTPException(status_code=503, detail="GitHub App is not configured")
        try:
            repository = parse_public_github_url(body.repository_url)
            installation = get_repository_installation(github_app_config, repository.full_name)
            if installation is None:
                raise HTTPException(
                    status_code=404,
                    detail="GrePurpl is not installed for this repository owner.",
                )
            account = installation["account"]
            github_installation_store.save_installation(
                actor_id=actor_id,
                account_login=account["login"],
                account_id=int(account["id"]),
                installation_id=int(installation["id"]),
            )
            result = check_installation_repository(
                github_app_config, repository.full_name, int(installation["id"])
            )
        except HTTPException:
            raise
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return public_check_result(result)

    @app.get("/v1/github/app/callback")
    def github_app_callback(
        installation_id: int | None = Query(default=None, gt=0),
        setup_action: str = Query(default=""),
        state: str = Query(min_length=32, max_length=256),
    ) -> RedirectResponse:
        """Validate GitHub's setup callback and bind the installation to its initiating user."""
        if github_app_config is None:
            raise HTTPException(status_code=503, detail="GitHub App is not configured")
        if installation_id is None or setup_action not in {"install", "update"}:
            raise HTTPException(status_code=400, detail="GitHub installation was not completed")
        state_hash = hashlib.sha256(state.encode("utf-8")).hexdigest()
        pending = github_installation_store.consume_pending_setup(state_hash)
        if pending is None:
            raise HTTPException(status_code=400, detail="Installation state is invalid or expired")
        try:
            installation = get_installation(github_app_config, installation_id)
            account = installation["account"]
            expected_owner = str(pending["repository_owner"])
            if account["login"].casefold() != expected_owner.casefold():
                raise HTTPException(
                    status_code=403,
                    detail="The GitHub installation account does not own the audited repository.",
                )
            repository_name = str(pending["repository_name"])
            repository_installation = get_repository_installation(
                github_app_config, f"{expected_owner}/{repository_name}"
            )
            if (
                repository_installation is None
                or int(repository_installation["id"]) != installation_id
            ):
                raise HTTPException(
                    status_code=403,
                    detail=(
                        "GrePurpl was installed, but this repository was not included. "
                        "Add the repository to the installation and retry."
                    ),
                )
            github_installation_store.save_installation(
                actor_id=str(pending["actor_id"]),
                account_login=account["login"],
                account_id=int(account["id"]),
                installation_id=installation_id,
            )
        except HTTPException:
            raise
        except (KeyError, TypeError, ValueError) as exc:
            raise HTTPException(
                status_code=400, detail="GitHub returned invalid installation data"
            ) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        frontend_url = env.get("GREPURPL_FRONTEND_URL", "").strip().rstrip("/")
        if not frontend_url.startswith("https://"):
            raise HTTPException(
                status_code=503,
                detail="GREPURPL_FRONTEND_URL must be configured with HTTPS",
            )
        return RedirectResponse(
            url=(
                f"{frontend_url}/dashboard?github_installation=success"
                f"&audit_id={pending['audit_id']}"
            ),
            status_code=303,
        )

    @app.post("/v1/audits/{audit_id}/remediation/pr", status_code=201)
    def propose_remediation_pr(
        audit_id: UUID,
        actor_id: str = Depends(actor_dependency),
    ) -> dict[str, object]:
        """Create a draft PR only after an isolated remediation passes its re-audit."""
        if not actor_id.strip():
            raise HTTPException(status_code=401, detail="Authentication required")
        if github_app_config is None:
            raise HTTPException(status_code=503, detail="GitHub App is not configured")
        source = app_store.get_remediation_source(audit_id, actor_id=actor_id)
        if source is None:
            raise HTTPException(status_code=404, detail="Completed audit not found")
        if source.get("source_kind") != "github" or not isinstance(source.get("source_ref"), str):
            raise HTTPException(
                status_code=422,
                detail="Automatic pull requests are available only for GitHub repository audits",
            )
        try:
            repository = parse_public_github_url(source["source_ref"])
            installation = get_repository_installation(github_app_config, repository.full_name)
            if installation is None:
                state = secrets.token_urlsafe(32)
                github_installation_store.create_pending_setup(
                    state_hash=hashlib.sha256(state.encode("utf-8")).hexdigest(),
                    actor_id=actor_id,
                    repository=repository.full_name,
                    audit_id=str(audit_id),
                )
                raise HTTPException(
                    status_code=409,
                    detail={
                        "code": "github_app_installation_required",
                        "message": (\n                            "Install or configure the GrePurpl GitHub App for this repository, " 
                            "then retry."\n                        ),
                        "install_url": installation_url(github_app_config, state),
                    },
                )
            account = installation["account"]
            github_installation_store.save_installation(
                actor_id=actor_id,
                account_login=account["login"],
                account_id=int(account["id"]),
                installation_id=int(installation["id"]),
            )
            access = check_installation_repository(
                github_app_config, repository.full_name, int(installation["id"])
            )
            permissions = access.get("permissions") or {}
            has_contents_write = permissions.get("contents") == "write"
            has_pull_requests_write = permissions.get("pull_requests") == "write"
            if not (has_contents_write and has_pull_requests_write):
                raise HTTPException(
                    status_code=403,
                    detail=(
                        "The GitHub App needs Contents: write and Pull requests: "
                        "write on this repository"
                    ),
                )
            token = access["_installation_token"]
            rules_path = Path(env.get("GREPURPL_RULES_PATH", "rules/semgrep.yml"))
            if not rules_path.is_file():
                raise RuntimeError("GrePurpl remediation rules are not available on this server")
            engines = tuple(source.get("engines") or ())
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                checkout = root / "repository"
                retrieved = fetch_public_repository(
                    repository, checkout, token=token, allow_private=True
                )
                if retrieved.commit_sha != source.get("commit_sha"):
                    raise HTTPException(
                        status_code=409,
                        detail=(
                            "Repository changed after this audit. "
                            "Run a new audit before remediation."
                        ),
                    )
                outcome = remediate_directory(
                    checkout,
                    rules_path=rules_path,
                    engines=engines,
                    workspace_parent=root,
                )
                if not outcome.ready_for_pr:
                    raise HTTPException(
                        status_code=409,
                        detail={
                            "message": "No remediation is safe to propose automatically.",
                            "reasons": list(outcome.reasons_not_ready),
                        },
                    )
                result = open_pull_request(
                    GitHubRepository(repository.owner, repository.name),
                    outcome,
                    token=token,
                )
            return {
                "pull_request_url": result.url,
                "pull_request_number": result.number,
                "branch": result.branch,
                "draft": True,
                "verified_fixes": [
                    {
                        "package": fix.package,
                        "from_version": fix.from_version,
                        "to_version": fix.to_version,
                        "file": fix.file,
                    }
                    for fix in outcome.verified_fixes
                ],
            }
        except HTTPException:
            raise
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    return app
