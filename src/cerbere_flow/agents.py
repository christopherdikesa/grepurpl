"""The four SecOps agents and the deterministic inbox router.

No LLM here: a message is routed by intent to one agent, and that agent answers with
what the platform can really do *today* (it never pretends a feature is live)."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any
from uuid import UUID

from cerbere_flow.jobs import QuotaExceeded
from cerbere_flow.repository import parse_public_github_url


@dataclass(frozen=True, slots=True)
class Agent:
    key: str
    team: str
    role: str
    tagline: str
    can_do_now: tuple[str, ...]
    coming: tuple[str, ...]
    brief: str  # prompt handed to a coding agent through the MCP server


AGENTS: tuple[Agent, ...] = (
    Agent(
        "red",
        "Red Team",
        "The attacker",
        "I break things so nobody else can.",
        ("Point out where to look first, using the latest scan",),
        ("Exploit validation in a sandbox", "Proof-of-concept for confirmed findings"),
        "Act as a red-team reviewer. For the change under review, list realistic attack paths "
        "(inputs reaching SQL, shell, file paths, deserialisation, secrets). Be concrete but give "
        "only minimal, safe proof-of-concepts against local test code. Never target third-party "
        "systems.",
    ),
    Agent(
        "blue",
        "Blue Team",
        "The defender",
        "I watch, compare and catch regressions.",
        ("Compare your latest audit with the previous one", "Say what is new or fixed"),
        ("Continuous regression tests", "Alert routing"),
        "Act as a blue-team reviewer. Compare the code before and after, flag regressions, missing "
        "validation, weakened checks and new dependencies, and say which tests would catch them.",
    ),
    Agent(
        "green",
        "Green Team",
        "The fixer",
        "I turn findings into small, safe fixes.",
        ("Plan dependency upgrades with proof (CLI / MCP)",),
        ("Pull requests from the dashboard", "Code patches such as SQL parameterisation"),
        "Act as a green-team engineer. Fix the vulnerability with the smallest safe change, keep "
        "behaviour identical, add a regression test, then re-run the scan to prove it is gone.",
    ),
    Agent(
        "yellow",
        "Yellow Team",
        "The coordinator",
        "I run the scans and keep the loop going.",
        ("Scan a public GitHub repo", "Schedule a recurring scan"),
        ("Slack, Discord, Teams and WhatsApp alerts", "Datadog telemetry export"),
        "Act as the security coordinator. Run the audit, summarise results in plain language, "
        "prioritise by real risk and propose the next step.",
    ),
)
BY_KEY = {a.key: a for a in AGENTS}

_URL = re.compile(r"https://github\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+")
_SCHEDULE = re.compile(
    r"\b(every|each|toutes? les|chaque|daily|quotidien|hourly|twice|weekly|hebdo|par jour|per day"
    r"|times a day|fois par jour)\b",
    re.I,
)
_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("scan", re.compile(r"\b(scan|scanne|audit|analy[sz]e|analyse|check|v[ée]rifie)\b", re.I)),
    (
        "fix",
        re.compile(r"\b(fix|patch|corrig\w*|r[ée]par\w*|upgrade|update|mets? [àa] jour)\b", re.I),
    ),
    (
        "attack",
        re.compile(r"\b(attack|attaqu\w*|exploit\w*|pentest|poc|prove|prouve|hack)\b", re.I),
    ),
    (
        "watch",
        re.compile(
            r"\b(monitor|regress\w*|diff|chang\w*|new|nouveau\w*|surveill\w*|status"
            r"|statut|history|historique)\b",
            re.I,
        ),
    ),
)


def parse_interval_hours(text: str) -> int | None:
    """Understand 'every 12h', 'toutes les 6 heures', 'twice a day', 'daily', 'weekly'..."""
    lowered = text.lower()
    if m := re.search(
        r"(?:every|toutes? les|each|chaque)\s+(\d+)\s*(?:h\b|hours?|heures?)", lowered
    ):
        return int(m[1])
    if m := re.search(r"(\d+)\s*(?:x|times|fois)\s*(?:a|per|par|/)?\s*(?:day|jour)", lowered):
        return max(1, 24 // max(1, int(m[1])))
    if "twice" in lowered:
        return 12
    if re.search(r"\b(hourly|chaque heure)\b", lowered):
        return 1
    if re.search(r"\b(weekly|hebdo|chaque semaine)\b", lowered):
        return 168
    if re.search(r"\b(daily|quotidien|chaque jour|every day|tous les jours)\b", lowered):
        return 24
    return None


def _help() -> str:
    lines = ["Here is what we can do for you right now:"]
    for agent in AGENTS:
        lines.append(f"- {agent.team}: " + "; ".join(agent.can_do_now))
    lines.append('Try: "scan https://github.com/owner/repo" or "audit it every 12h".')
    return "\n".join(lines)


def respond(store: Any, actor_id: str, text: str) -> tuple[str, str]:
    """Route one user message. Returns (agent_key, reply_text)."""
    url_match = _URL.search(text)
    repo = None
    if url_match:
        try:
            repo = parse_public_github_url(url_match[0].removesuffix(".git"))
        except ValueError:
            repo = None
    interval = parse_interval_hours(text) if _SCHEDULE.search(text) else None
    intents = {name for name, pattern in _RULES if pattern.search(text)}

    if repo and interval:
        try:
            store.create_schedule(
                actor_id=actor_id,
                repository=repo.full_name,
                source_ref=f"https://github.com/{repo.full_name}",
                interval_hours=interval,
            )
        except QuotaExceeded:
            return "yellow", "You already have the maximum number of schedules. Remove one first."
        except ValueError as exc:
            return "yellow", f"I couldn't schedule that: {exc}."
        return "yellow", (
            f"Done. I'll scan {repo.full_name} every {interval}h, starting now. "
            "Blue Team will tell you what changed after each run."
        )
    if repo and ("scan" in intents or not intents):
        try:
            audit_id = store.create_job(
                actor_id=actor_id,
                source_kind="github",
                repository=repo.full_name,
                source_ref=f"https://github.com/{repo.full_name}",
            )
        except QuotaExceeded:
            return "yellow", "You have too many scans running. Let one finish, then ask again."
        return "yellow", f"On it. Scan of {repo.full_name} queued (id {audit_id}). Check Audits."
    if "fix" in intents:
        return "green", (
            "I can plan dependency upgrades and prove them today: run `grepurpl-fix --path .` or "
            "ask your coding agent through the grepurpl MCP server. Opening pull requests from "
            "this dashboard and code patches (like parameterising SQL) are not live yet."
        )
    if "attack" in intents:
        return "red", (
            "I can't run exploits yet: dynamic validation isn't live, and I won't pretend it is. "
            "Ask Yellow for a scan so we know where to look first. When I go live I'll only attack "
            "code you submitted, inside a sandbox."
        )
    if "watch" in intents:
        audits = store.list_audits(actor_id=actor_id, limit=1)
        if not audits:
            return "blue", "Nothing to compare yet. Ask Yellow to scan a repo first."
        latest = audits[0]
        if latest["status"] != "completed":
            return "blue", f"Your latest audit is {latest['status']}. I'll compare once it's done."
        diff = store.audit_diff(UUID(latest["audit_id"]), actor_id=actor_id)
        if not diff or diff.get("previous_audit_id") is None:
            return (
                "blue",
                "First audit of that repo: baseline saved. I compare from the next one.",
            )
        note = "" if diff["comparable"] else " (rules changed, so treat this as indicative)"
        return "blue", (
            f"Since the previous audit: {len(diff['new'])} new, {len(diff['resolved'])} "
            f"resolved, {diff['unchanged']} unchanged{note}."
        )
    return "yellow", _help()


def agents_public() -> list[dict[str, Any]]:
    return [{k: v for k, v in asdict(a).items() if k != "brief"} for a in AGENTS]
