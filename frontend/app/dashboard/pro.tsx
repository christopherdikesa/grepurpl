"use client";
import { useEffect, useState } from "react";
import type { Audit, Detail, Finding, Schedule } from "./data";

export const SEV = ["critical", "high", "medium", "low", "info"];
export type Row = Finding & { repo: string; auditId: string };
export const rowsOf = (projects: Detail[]): Row[] => projects.flatMap((p) => p.findings.map((f) => ({ ...f, repo: p.report.repository, auditId: p.id })))
  .sort((a, b) => SEV.indexOf(a.severity.toLowerCase()) - SEV.indexOf(b.severity.toLowerCase()));
const sev = (f: Finding) => f.severity.toLowerCase();
const where = (f: Finding) => `${f.evidence.file_path}${f.evidence.start_line ? `:${f.evidence.start_line}` : ""}`;
const Mark = ({ s }: { s: string }) => <i className={`mk ${s}`} title={s}><b /><b /><b /><b /></i>;
const Bar = ({ rows }: { rows: Finding[] }) => <span className="bar" role="img" aria-label={SEV.map((s) => `${rows.filter((f) => sev(f) === s).length} ${s}`).join(", ")}>
  {SEV.map((s) => { const n = rows.filter((f) => sev(f) === s).length; return n ? <i key={s} className={s} style={{ flex: n }} /> : null; })}</span>;

export function Overview({ projects, audits, schedules, open, go }: { projects: Detail[]; audits: Audit[]; schedules: Schedule[]; open: (r: Row) => void; go: (v: string, id?: string) => void }) {
  const rows = rowsOf(projects);
  const resolved = projects.reduce((n, p) => n + (p.diff?.resolved?.length ?? 0), 0);
  const fresh = projects.reduce((n, p) => n + (p.diff?.new?.length ?? 0), 0);
  const watched = schedules.filter((s) => s.enabled);
  const end = Math.max(0, ...audits.map((a) => Date.parse(a.created_at)));
  const running = audits.filter((a) => !["completed", "failed"].includes(a.status)).length;
  const failed = audits.filter((a) => a.status === "failed").length;
  const sources = [...new Set(rows.map((f) => f.evidence.source))].map((s) => [s, rows.filter((f) => f.evidence.source === s).length] as const).sort((a, b) => b[1] - a[1]);
  const has = projects.length > 0;
  const short = (t: number) => new Date(t).toLocaleDateString("en-US", { month: "short", day: "numeric" });
  const days = Array.from({ length: 14 }, (_, i) => audits.filter((a) => Math.floor((end - Date.parse(a.created_at)) / 864e5) === 13 - i).length);
  const kpis: [string, number | string, string, string][] = [
    ["Open findings", has ? rows.length : "–", `${projects.length} scanned project(s)`, "findings"],
    ["Critical and high", has ? rows.filter((f) => ["critical", "high"].includes(sev(f))).length : "–", "Handle these first", "findings"],
    ["Resolved", has ? resolved : "–", has ? `Proven by rescan, ${fresh} new` : "Needs a completed scan", "verify"],
    ["Watched", watched.length, "Repositories rescanned on schedule", "monitoring"],
  ];
  return (<>
    {running > 0 && <p className="flash live" role="status">{running} scan(s) queued or running. Results appear here when they finish.</p>}
    <div className="kpis">{kpis.map(([label, n, note, to]) => <button key={label} onClick={() => go(to)}><span>{label}</span><strong>{n}</strong><small>{note}</small></button>)}</div>
    <div className="grid">
      <section className="box wide"><header><h2>Fix next</h2><button onClick={() => go("findings")}>All findings</button></header>
        {rows.length === 0 && <p className="empty">{has ? "No open finding in the latest scans." : "No completed results to show yet."}</p>}
        {rows.slice(0, 5).map((f, i) => <button key={i} className="row" onClick={() => open(f)}><Mark s={sev(f)} /><span><b>{f.title}</b><code>{where(f)}</code></span><em>{f.repo}</em></button>)}</section>
      <section className="box"><header><h2>Scan activity</h2><span>14 days</span></header>
        <div className="spark">{days.map((n, i) => <i key={i} title={`${n} scan(s)`} style={{ height: `${8 + (n / Math.max(1, ...days)) * 92}%` }} data-on={n ? "" : undefined} />)}</div>
        {end > 0 && <div className="axis"><span>{short(end - 13 * 864e5)}</span><span>{short(end)}</span></div>}
        <ul className="feed">{audits.slice(0, 4).map((a) => <li key={a.audit_id}><i className={`dot ${a.status}`} /><span>{a.repository}</span><time>{new Date(a.created_at).toLocaleDateString("en-US", { month: "short", day: "numeric" })}</time></li>)}</ul></section>
    </div>
    <div className="grid thirds">
      <section className="box"><header><h2>Severity</h2><span>Open findings</span></header>
        <ul className="meter">{SEV.map((s) => { const n = rows.filter((f) => sev(f) === s).length; return <li key={s} className={s}><span>{s}</span><i><b style={{ width: `${(n / Math.max(1, rows.length)) * 100}%` }} /></i><em>{n}</em></li>; })}</ul></section>
      <section className="box"><header><h2>Detected by</h2><span>Scanner</span></header>
        {sources.length === 0 ? <p className="empty">No data yet.</p> : <ul className="meter">{sources.map(([s, n]) => <li key={s}><span>{s}</span><i><b style={{ width: `${(n / rows.length) * 100}%` }} /></i><em>{n}</em></li>)}</ul>}</section>
      <section className="box"><header><h2>Scan status</h2><span>{audits.length} recent</span></header>
        <ul className="meter">{([["completed", audits.length - running - failed, "done"], ["in progress", running, "medium"], ["failed", failed, "critical"]] as const).map(([label, n, tone]) => <li key={label} className={tone}><span>{label}</span><i><b style={{ width: `${(n / Math.max(1, audits.length)) * 100}%` }} /></i><em>{n}</em></li>)}</ul></section>
    </div>
    <section className="box"><header><h2>Projects</h2><button onClick={() => go("audits")}>Scan history</button></header>
      {!has && <p className="empty">Projects appear after their first completed scan.</p>}
      <div className="scroll"><table><thead><tr><th>Repository</th><th>Risk mix</th><th>Open</th><th>Resolved</th><th>New</th><th>Monitoring</th></tr></thead><tbody>
        {projects.map((p) => <tr key={p.id} tabIndex={0} onClick={() => go("audit", p.id)} onKeyDown={(e) => e.key === "Enter" && go("audit", p.id)}>
          <td><b>{p.report.repository}</b></td><td><Bar rows={p.findings} /></td><td>{p.findings.length}</td><td className="good">{p.diff?.resolved?.length ?? "–"}</td><td>{p.diff?.new?.length ?? "–"}</td>
          <td>{watched.some((s) => s.repository.endsWith(p.report.repository)) ? "On" : "Off"}</td></tr>)}
      </tbody></table></div></section>
  </>);
}

export function Explorer({ rows, initial, copy, verify }: { rows: Row[]; initial?: string; copy: (t: string) => void; verify: () => void }) {
  const [level, setLevel] = useState("all");
  const [q, setQ] = useState("");
  const [picked, setPicked] = useState(initial ?? "");
  const key = (f: Row) => `${f.auditId}|${f.title}|${where(f)}`;
  const list = rows.filter((f) => (level === "all" || sev(f) === level) && `${f.title} ${f.repo} ${f.evidence.file_path}`.toLowerCase().includes(q.toLowerCase()));
  const cur = list.find((f) => key(f) === picked) ?? list[0];
  const fix = cur?.package && cur.fixed_versions?.length ? `Upgrade ${cur.package} to ${cur.fixed_versions[0]}` : "";
  const step = (d: number) => { const n = list[Math.min(list.length - 1, Math.max(0, list.indexOf(cur) + d))]; if (n) setPicked(key(n)); };
  return (
    <div className="explorer box">
      <div className="tools">{["all", ...SEV.slice(0, 4)].map((s) => <button key={s} aria-pressed={level === s} onClick={() => setLevel(s)}>{s}<span>{s === "all" ? rows.length : rows.filter((f) => sev(f) === s).length}</span></button>)}
        <input aria-label="Filter findings" placeholder="Filter by file, title or repository" value={q} onChange={(e) => setQ(e.target.value)} /></div>
      {!cur ? <p className="empty">No finding matches. A clean result is not proof the code is secure.</p> : <div className="split">
        <div className="items" onKeyDown={(e) => { if (["ArrowDown", "j"].includes(e.key)) { e.preventDefault(); step(1); } if (["ArrowUp", "k"].includes(e.key)) { e.preventDefault(); step(-1); } }}>
          {list.map((f) => <button key={key(f)} className="row" aria-current={f === cur} onClick={() => setPicked(key(f))}><Mark s={sev(f)} /><span><b>{f.title}</b><code>{where(f)}</code></span></button>)}</div>
        <article>
          <p className="crumbs">{cur.repo} / {cur.evidence.file_path.split("/").join(" / ")}</p>
          <h3>{cur.title}</h3>
          <dl><div><dt>Severity</dt><dd className={sev(cur)}>{cur.severity}</dd></div><div><dt>Scanner</dt><dd>{cur.evidence.source}</dd></div><div><dt>Line</dt><dd>{cur.evidence.start_line ?? "–"}</dd></div>{cur.cwe_ids.length > 0 && <div><dt>Weakness</dt><dd>{cur.cwe_ids.join(", ")}</dd></div>}</dl>
          <h4>Evidence</h4><p>{cur.description}</p><p className="muted">A scanner signal is not proof the flaw is exploitable.</p>
          <h4>Remediation</h4>
          {fix ? <pre className="diff"><span>{cur.evidence.file_path}</span><ins>{`+ ${cur.package} ${cur.fixed_versions?.[0]}`}</ins></pre> : <p>Change the code at <code>{where(cur)}</code>, then scan again.</p>}
          <div className="actions"><button className="b" onClick={() => copy(`Fix this finding in ${cur.repo}.\n${cur.title}\nLocation: ${where(cur)}\n${fix || cur.description}\nDo not change unrelated code.`)}>Copy prompt for my agent</button><button className="b ghost" onClick={verify}>Verify a fix</button></div>
        </article>
      </div>}
    </div>
  );
}

export function Palette({ items, close }: { items: { label: string; hint: string; run: () => void }[]; close: () => void }) {
  const [q, setQ] = useState("");
  const [i, setI] = useState(0);
  const list = items.filter((x) => `${x.label} ${x.hint}`.toLowerCase().includes(q.toLowerCase())).slice(0, 8);
  useEffect(() => {
    const esc = (e: KeyboardEvent) => e.key === "Escape" && close();
    addEventListener("keydown", esc);
    return () => removeEventListener("keydown", esc);
  }, [close]);
  return (
    <div className="palette" onClick={close}><div role="dialog" aria-label="Command menu" onClick={(e) => e.stopPropagation()}>
      <input autoFocus aria-label="Search" placeholder="Jump to a page, project or finding" value={q} onChange={(e) => { setQ(e.target.value); setI(0); }}
        onKeyDown={(e) => { if (e.key === "ArrowDown") setI(Math.min(i + 1, list.length - 1)); if (e.key === "ArrowUp") setI(Math.max(i - 1, 0)); if (e.key === "Enter") list[i]?.run(); }} />
      {list.map((x, n) => <button key={n} aria-current={n === i} onMouseEnter={() => setI(n)} onClick={x.run}><span>{x.label}</span><small>{x.hint}</small></button>)}
    </div></div>
  );
}
