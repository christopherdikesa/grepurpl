"""Start the GitHub Actions worker as soon as a job is queued (optional).

GitHub's cron is often late by many minutes. With GREPURPL_ACTIONS_TOKEN (fine-grained
token, "Actions: write" on the GrePurpl repository only) and GREPURPL_ACTIONS_REPOSITORY
(owner/name) the API starts the workflow itself. The cron remains the fallback.
"""
from __future__ import annotations

import logging
from collections.abc import Mapping

import httpx

LOGGER = logging.getLogger("cerbere.dispatch")


def workflow_for(method: str, path: str) -> str | None:
    if method != "POST":
        return None
    if path.endswith("/remediation/pr"):
        return "remediation-worker.yml"
    queues_audit = path.startswith(
        ("/v1/audits", "/v1/domain-audits", "/v1/comprehensive-audits", "/v1/public/scans")
    )
    return "worker.yml" if queues_audit else None


def dispatch_workflow(env: Mapping[str, str], workflow: str) -> None:
    token = env.get("GREPURPL_ACTIONS_TOKEN", "").strip()
    repository = env.get("GREPURPL_ACTIONS_REPOSITORY", "").strip()
    if not token or repository.count("/") != 1:
        return
    try:
        response = httpx.post(
            f"https://api.github.com/repos/{repository}/actions/workflows/{workflow}/dispatches",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            json={"ref": env.get("GREPURPL_ACTIONS_REF", "").strip() or "main"},
            timeout=10.0,
        )
        if response.status_code >= 300:
            LOGGER.warning("could not start %s: HTTP %s", workflow, response.status_code)
    except httpx.HTTPError as exc:
        LOGGER.warning("could not start %s: %s", workflow, exc.__class__.__name__)
