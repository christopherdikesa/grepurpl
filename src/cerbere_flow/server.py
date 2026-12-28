"""Production ASGI entry point configured from environment variables.

    uvicorn --factory cerbere_flow.server:create_app_from_env

Required: CERBERE_DATABASE_URL, CERBERE_OIDC_ISSUER, CERBERE_OIDC_AUDIENCE,
CERBERE_OIDC_JWKS_URL. Optional: CERBERE_OIDC_TENANT_CLAIM (default tenant_id),
CERBERE_UPLOAD_DIR (enables ZIP upload), CERBERE_CORS_ORIGINS (comma-separated),
GREPURPL_IP_SALT (enables anonymous public scans), GREPURPL_TRUST_PROXY=1 and
GREPURPL_TRUSTED_PROXY_CIDRS (behind explicitly trusted proxies), and the
GitHub App settings GITHUB_APP_ID, GITHUB_APP_PRIVATE_KEY,
GITHUB_APP_INSTALLATION_ID, GITHUB_APP_ALLOWED_REPOSITORIES.
"""

from __future__ import annotations

import ipaddress
import os
import tempfile
from collections.abc import Mapping
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from cerbere_flow.api import create_app
from cerbere_flow.auth import create_oidc_actor_dependency
from cerbere_flow.github import fetch_public_repository
from cerbere_flow.platform_store import PostgresPlatformStore
from cerbere_flow.github_app import (
    GitHubAppConfig,
    check_installation_repository,
    public_check_result,
)
from cerbere_flow.platform_store import PostgresPlatformStore
from cerbere_flow.pullrequest import open_pull_request
from cerbere_flow.remediate import remediate_directory
from cerbere_flow.repository import GitHubRepository, parse_public_github_url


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

    class GitHubAppCheckRequest(BaseModel):
        repository_url: str = Field(min_length=1, max_length=2048)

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
            if repository.full_name.lower() not in github_app_config.allowed_repositories:
                raise HTTPException(
                    status_code=403,
                    detail="Repository is not enabled for this installation check",
                )
            result = check_installation_repository(github_app_config, repository.full_name)
        except HTTPException:
            raise
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return public_check_result(result)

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
            if repository.full_name.lower() not in github_app_config.allowed_repositories:
                raise HTTPException(
                    status_code=403, detail="Repository is not enabled for GitHub App remediation"
                )
            access = check_installation_repository(github_app_config, repository.full_name)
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
