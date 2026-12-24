# Platform features

## Anonymous public scan (traction)

`POST /v1/public/scans` takes a public GitHub URL, needs no account, and queues a scan owned by a
reserved anonymous owner. Visitors get a **teaser**: status and finding counts by severity, never
titles, paths or code. They sign in and `POST /v1/public/scans/{id}/claim` to move the audit to their account.

Guards: 3 scans per visitor per hour, 10 per day, 25 anonymous scans in flight globally; GitHub URLs only
(no ZIP for anonymous users).

**Traction without tracking.** Each scan records a salted hash of the visitor's IP (the salt includes the
date, so it counts unique visitors per day and cannot follow anyone across days) plus the public repo name.
Raw IPs are never stored.

```sql
SELECT date_trunc('day', created_at) AS day, count(*) AS scans,
       count(DISTINCT ip_hash) AS visitors, count(*) FILTER (WHERE claimed_by IS NOT NULL) AS signed_up
FROM public_scans GROUP BY 1 ORDER BY 1 DESC;
```
(`PostgresPlatformStore.traction_stats()` runs the same query.)

## Scheduler

`/v1/schedules` (1 to 168 hours, 5 per user). `grepurpl-scheduler` queues an audit for each due schedule;
the worker runs it. `GET /v1/audits/{id}/diff` shows what is new, resolved or unchanged since the previous
audit of the same repository (and warns when the rule pack changed). A run is skipped, not queued twice, when
the owner already has too many audits running.

## The four agents and the inbox

`POST /v1/inbox` routes your message to one agent by intent (no LLM, deterministic) and stores both messages.

| Agent | Handles | Live today |
| --- | --- | --- |
| Yellow (coordinator) | scan, schedule, help | Queues scans and schedules |
| Blue (defender) | what changed, status | Diff against the previous audit |
| Green (fixer) | fix, upgrade | Points to the verified dependency fixer; says PRs from the dashboard are not live |
| Red (attacker) | attack, exploit | Says plainly that exploit validation is not live |

Agents never claim a capability that does not exist. Edit `agents.py` to change names, roles or briefs.

## MCP server

`grepurpl-mcp` (stdio) gives Codex, Claude Code and Cursor these tools: `audit_path`, `audit_github`,
`plan_fixes`, `compare_audits`, `list_agents`, `agent_brief`. It reads only inside `GREPURPL_MCP_ROOT`
(default: the current directory, symlinks resolved) and never writes or executes your project.
Set `GREPURPL_RULES` to the rule pack path.
