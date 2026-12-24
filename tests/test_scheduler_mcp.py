from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

import cerbere_flow.mcp_server as mcp_server
from cerbere_flow.jobs import QuotaExceeded
from cerbere_flow.scheduler import main as scheduler_main
from cerbere_flow.scheduler import tick


class Due:
    def __init__(self, items: list[dict[str, Any]], quota: bool = False) -> None:
        self.items, self.quota, self.created, self.linked = items, quota, [], []

    def claim_due_schedules(self) -> list[dict[str, Any]]:
        return self.items

    def create_job(self, **kw: Any):  # type: ignore[no-untyped-def]
        if self.quota:
            raise QuotaExceeded
        self.created.append(kw)
        return uuid4()

    def set_schedule_last_audit(self, schedule_id: Any, audit_id: Any) -> None:
        self.linked.append(schedule_id)


def due_item() -> dict[str, Any]:
    return {
        "id": uuid4(),
        "actor_id": "alice",
        "repository": "o/r",
        "source_ref": "https://github.com/o/r",
        "engines": ["semgrep"],
    }


def test_tick_queues_audits_for_due_schedules() -> None:
    store = Due([due_item(), due_item()])
    assert tick(store) == 2
    assert store.created[0]["engines"] == ("semgrep",) and len(store.linked) == 2


def test_tick_skips_owners_over_quota_without_crashing() -> None:
    store = Due([due_item()], quota=True)
    assert tick(store) == 0 and store.linked == []


def test_scheduler_requires_a_database_url(monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.delenv("CERBERE_DATABASE_URL", raising=False)
    assert scheduler_main(["--once"]) == 1


# ----------------------------------------------------------------------------- MCP


def test_mcp_exposes_the_expected_tools() -> None:
    tools = asyncio.run(mcp_server.mcp.list_tools())
    assert {t.name for t in tools} == {
        "audit_path",
        "audit_github",
        "plan_fixes",
        "compare_audits",
        "list_agents",
        "agent_brief",
    }


def test_mcp_refuses_paths_outside_the_allowed_root(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    root = tmp_path / "project"
    root.mkdir()
    (tmp_path / "secret").mkdir()
    (root / "link").symlink_to(tmp_path / "secret")
    monkeypatch.setenv("GREPURPL_MCP_ROOT", str(root))
    assert mcp_server._inside_root(".") == root.resolve()
    for bad in ("..", "../secret", "/etc", "link"):
        with pytest.raises(ValueError, match="outside"):
            mcp_server._inside_root(bad)


def test_mcp_audit_path_returns_a_compact_summary(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    import cerbere_flow.audit as audit
    from cerbere_flow.engines import EngineResult

    monkeypatch.setenv("GREPURPL_MCP_ROOT", str(tmp_path))
    monkeypatch.setattr(
        audit, "run_semgrep", lambda *a, **k: EngineResult("semgrep", "1", "success", ())
    )
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    rules = tmp_path / "rules.yml"
    rules.write_text("rules: []\n", encoding="utf-8")
    monkeypatch.setenv("GREPURPL_RULES", str(rules))
    result = mcp_server.audit_path(".", engines="semgrep")
    assert result["engines"] == {"semgrep": "success"} and result["findings"] == []
    assert "not proof" in result["note"]
    with pytest.raises(ValueError, match="subset"):
        mcp_server.audit_path(".", engines="nmap")


def test_mcp_agent_briefs() -> None:
    assert mcp_server.agent_brief("red").startswith("[grepurpl Red Team]")
    assert "green" in mcp_server.agent_brief("Green Team").lower()
    with pytest.raises(ValueError):
        mcp_server.agent_brief("purple")
    assert len(mcp_server.list_agents()) == 4


def test_mcp_server_speaks_the_protocol_over_stdio(tmp_path: Path) -> None:
    """Real handshake with the installed server process, as an agent would do it."""
    import shutil
    import sys

    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    exe = shutil.which("grepurpl-mcp")
    if exe is None:
        pytest.skip("grepurpl-mcp is not installed")

    async def run() -> tuple[set[str], str]:
        params = StdioServerParameters(command=exe, args=[], env={"PATH": "/usr/bin:/bin"})
        async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
            await session.initialize()
            names = {t.name for t in (await session.list_tools()).tools}
            result = await session.call_tool("agent_brief", {"team": "blue"})
            return names, result.content[0].text  # type: ignore[union-attr]

    names, text = asyncio.run(asyncio.wait_for(run(), 60))
    assert "audit_path" in names and text.startswith("[grepurpl Blue Team]")
    assert sys.version_info >= (3, 11)
