"""grepurpl MCP server: lets Codex, Claude Code, Cursor... audit code through grepurpl.

Runs locally over stdio, so your code never leaves your machine (public GitHub repos are
fetched from GitHub). It only *reads* files inside GREPURPL_MCP_ROOT (default: the current
directory) and never writes, executes or modifies your project.

Register it in your agent, for example:
    claude mcp add grepurpl -- grepurpl-mcp
    # or in mcp.json: {"command": "grepurpl-mcp", "env": {"GREPURPL_RULES": "/path/semgrep.yml"}}
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from cerbere_flow.agents import AGENTS, BY_KEY, agents_public
from cerbere_flow.audit import (
    KNOWN_ENGINES,
    audit_directory,
    audit_public_repository,
    report_to_dict,
)
from cerbere_flow.remediate import remediate_directory
from cerbere_flow.verify import compare_reports

mcp = FastMCP("grepurpl")
MAX_FINDINGS = 40


def _root() -> Path:
    return Path(os.environ.get("GREPURPL_MCP_ROOT", ".")).resolve()


def _inside_root(path: str) -> Path:
    """Resolve ``path`` and refuse anything outside the allowed root (symlinks included)."""
    root = _root()
    resolved = (root / path).resolve()
    if resolved != root and root not in resolved.parents:
        raise ValueError(f"Path is outside the allowed root ({root})")
    return resolved


def _rules() -> Path:
    return Path(os.environ.get("GREPURPL_RULES", "rules/semgrep.yml"))


def _engines(value: str) -> tuple[str, ...]:
    chosen = tuple(p.strip() for p in value.split(",") if p.strip())
    if not chosen or set(chosen) - set(KNOWN_ENGINES):
        raise ValueError(f"engines must be a subset of {list(KNOWN_ENGINES)}")
    return chosen


def summarize(report: dict[str, Any]) -> dict[str, Any]:
    """Compact, agent-friendly view of a report (no secrets: they are never stored)."""
    findings = [f for e in report["engines"] for f in e["findings"]]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: order.get(str(f["severity"]), 5))
    return {
        "source": report["repository"],
        "score_status": report["score"]["score_status"],
        "finding_count": len(findings),
        "engines": {e["engine"]: e["status"] for e in report["engines"]},
        "findings": [
            {
                "severity": f["severity"],
                "title": f["title"],
                "file": f["evidence"]["file_path"],
                "line": f["evidence"].get("start_line"),
                "package": f.get("package"),
                "fixed_versions": f.get("fixed_versions") or [],
            }
            for f in findings[:MAX_FINDINGS]
        ],
        "truncated": len(findings) > MAX_FINDINGS,
        "limitations": report["limitations"],
        "note": "A clean result is not proof the code is secure; see 'limitations'.",
    }


@mcp.tool()
def audit_path(
    path: str = ".", engines: str = "semgrep,trivy,osv,gitleaks,hardening,checkov,zizmor"
) -> dict[str, Any]:
    """Audit a local folder (static analysis, secrets, dependencies). Nothing is executed."""
    report = audit_directory(_inside_root(path), rules_path=_rules(), engines=_engines(engines))
    return summarize(json.loads(json.dumps(report_to_dict(report), default=str)))


@mcp.tool()
def audit_github(
    url: str, engines: str = "semgrep,trivy,osv,gitleaks,hardening,checkov,zizmor"
) -> dict[str, Any]:
    """Audit a public GitHub repository (https://github.com/owner/repo)."""
    report = audit_public_repository(url, rules_path=_rules(), engines=_engines(engines))
    return summarize(json.loads(json.dumps(report_to_dict(report), default=str)))


@mcp.tool()
def plan_fixes(
    path: str = ".",
    engines: str = "semgrep,trivy,osv,gitleaks,hardening,checkov,zizmor",
) -> dict[str, Any]:
    """Dry run: propose dependency fixes, re-audit a copy and prove them. Files are not changed.

    Returns a unified diff you can apply yourself when ``ready_for_pr`` is true.
    """
    outcome = remediate_directory(
        _inside_root(path), rules_path=_rules(), engines=_engines(engines)
    )
    comparison = outcome.comparison
    return {
        "ready_for_pr": outcome.ready_for_pr,
        "reasons_not_ready": list(outcome.reasons_not_ready),
        "verified": [
            f"{f.package} {f.from_version} -> {f.to_version}" for f in outcome.verified_fixes
        ],
        "skipped": [{"package": s.package, "reason": s.reason} for s in outcome.proposal.skipped],
        "effectiveness_percent": comparison.effectiveness_percent if comparison else None,
        "diff": outcome.diff,
    }


@mcp.tool()
def compare_audits(before_json: str, after_json: str) -> dict[str, Any]:
    """Compare two saved audit reports (paths to JSON files) to prove a fix."""
    loaded = [
        json.loads(_inside_root(p).read_text(encoding="utf-8")) for p in (before_json, after_json)
    ]
    from dataclasses import asdict

    return asdict(compare_reports(loaded[0], loaded[1]))


@mcp.tool()
def list_agents() -> list[dict[str, Any]]:
    """The four grepurpl SecOps agents: what each does today and what is coming."""
    return agents_public()


@mcp.tool()
def agent_brief(team: str) -> str:
    """Prompt to adopt a grepurpl agent's role while reviewing code: red, blue, green or yellow."""
    agent = BY_KEY.get(team.strip().lower().removesuffix(" team"))
    if agent is None:
        raise ValueError(f"team must be one of {[a.key for a in AGENTS]}")
    return f"[grepurpl {agent.team}] {agent.brief}"


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
