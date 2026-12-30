"""Production ASGI entry point configured from environment variables.

    uvicorn --factory cerbere_flow.server:create_app_from_env

Required: CERBERE_DATABASE_URL, CERBERE_OIDC_ISSUER, CERBERE_OIDC_AUDIENCE,
CERBERE_OIDC_JWKS_URL. Optional: CERBERE_OIDC_TENANT_CLAIM (default tenant_id),
CERBERE_UPLOAD_DIR (enables ZIP upload), CERBERE_CORS_ORIGINS (comma-separated),
GREPURPL_IP_SALT (enables anonymous public scans), GREPURPL_TRUST_PROXY=1 and
GREPURPL_TRUSTED_PROXY_CIDRS (behind explicitly trusted proxies), and the
GitHub App settings GITHUB_APP_ID, GITHUB_APP_PRIVATE_KEY,
GITHUB_APP_SLUG, GITHUB_APP_CLIENT_ID, GITHUB_APP_CLIENT_SECRET, GREPURPL_FRONTEND_URL.
Optional, to start workers immediately: GREPURPL_ACTIONS_TOKEN, GREPURPL_ACTIONS_REPOSITORY.
"""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, Request, Response
from starlette.background import BackgroundTask

from cerbere_flow.api import create_app
from cerbere_flow.api_github import register_github_routes
from cerbere_flow.auth import create_oidc_actor_dependency
from cerbere_flow.dispatch import dispatch_workflow, workflow_for
from cerbere_flow.github_app import GitHubAppConfig
from cerbere_flow.github_installation_store import GitHubInstallationStore
from cerbere_flow.platform_store import PostgresPlatformStore
from cerbere_flow.remediation_jobs import RemediationJobStore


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
    register_github_routes(
        app,
        actor_dependency,
        config=GitHubAppConfig.from_env(dict(env)),
        installations=GitHubInstallationStore(_required(env, "CERBERE_DATABASE_URL")),
        jobs=RemediationJobStore(_required(env, "CERBERE_DATABASE_URL")),
        audits=platform_store,
        env=env,
    )

    @app.middleware("http")
    async def start_worker(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        workflow = workflow_for(request.method, request.url.path)
        if workflow and response.status_code == 202:
            response.background = BackgroundTask(dispatch_workflow, env, workflow)
        return response

    return app
