/* eslint-disable @next/next/no-img-element */
"use client";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useState } from "react";
import { Activity, FolderGit2, Home, Menu, MessagesSquare, Moon, PanelLeft, Plug, Plus, Settings, Sun, Users } from "lucide-react";
import BranchedMenu from "../../landing/rb/BranchedMenu";
import { agentImg } from "@/lib/agents";
import { api } from "@/lib/api";
import { supabase } from "@/lib/supabase";
import { SAMPLE, type Agent, type Audit, type Detail, type Diff, type Finding, type Message, type Report, type Schedule } from "./data";
import "./dashboard.css";

const icon = (I: typeof Home) => <I size={16} />;
const MENU = [
  { label: "Workspace", icon: Home, children: [{ value: "overview", label: "Overview", icon: icon(Home) }, { value: "scan", label: "New scan", icon: icon(Plus) }, { value: "audits", label: "Audits and findings", icon: icon(FolderGit2) }] },
  { label: "Automation", icon: Activity, children: [{ value: "monitoring", label: "Monitoring", icon: icon(Activity) }, { value: "inbox", label: "Ask the team", icon: icon(MessagesSquare) }, { value: "team", label: "Purple team", icon: icon(Users) }] },
  { label: "Setup", icon: Settings, children: [{ value: "integrations", label: "Integrations", icon: icon(Plug) }, { value: "settings", label: "Settings", icon: icon(Settings) }] },
];
const PAGES = MENU.flatMap((m) => m.children);
const GITHUB = /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+?(\.git)?\/?$/;
const SEVERITY = ["critical", "high", "medium", "low", "info"];
const PENDING = (a: Audit) => !["completed", "failed"].includes(a.status);
const date = (d: string) => new Date(d).toLocaleDateString("en-US", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });

/** Never let a broken Supabase configuration crash the dashboard render. */
function safeSupabase() {
  try {
    return supabase();
  } catch (error) {
    console.error("[GrePurpl] Supabase client initialization failed:", error);
    return null;
  }
}

function Dashboard() {
  const router = useRouter();
  const params = useSearchParams();
  const view = params.get("v") ?? "overview";
  const client = safeSupabase();
  const demo = !client;
  const [ready, setReady] = useState(demo);
  const [email, setEmail] = useState(demo ? "preview@example.com" : "");
  const [audits, setAudits] = useState<Audit[]>(demo ? SAMPLE.audits : []);
  const [schedules, setSchedules] = useState<Schedule[]>(demo ? SAMPLE.schedules : []);
  const [messages, setMessages] = useState<Message[]>(demo ? SAMPLE.messages : []);
  const [agents, setAgents] = useState<Agent[]>(demo ? SAMPLE.agents : []);
  const [detail, setDetail] = useState<Detail | null>(demo ? SAMPLE.detail : null);
  const [flash, setFlash] = useState("");
  const [theme, setTheme] = useState("dark");
  const [side, setSide] = useState("open");
  const [drawer, setDrawer] = useState(false);

  const go = (v: string, id?: string) => { setDrawer(false); setFlash(""); router.push(`/dashboard?v=${v}${id ? `&id=${id}` : ""}`); };
  const pref = (key: string, value: string) => { (key === "theme" ? setTheme : setSide)(value); try { localStorage.setItem(`gp-${key}`, value); } catch {} };

  const refresh = useCallback(async () => {
    if (!safeSupabase()) return;
    try {
      const [a, s, m] = await Promise.all([
        api<{ audits: Audit[] }>("/v1/audits?limit=50"),
        api<{ schedules: Schedule[] }>("/v1/schedules"),
        api<{ messages: Message[] }>("/v1/inbox"),
      ]);
      if (a.data) setAudits(a.data.audits);
      if (s.data) setSchedules(s.data.schedules);
      if (m.data) setMessages([...m.data.messages].reverse());
      if (!a.ok) setFlash("We can’t reach the grepurpl API right now.");
    } catch (error) {
      console.error("[GrePurpl] Dashboard refresh failed:", error);
      setFlash("Dashboard data could not be refreshed. Please retry.");
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    requestAnimationFrame(() => {
      try {
        setTheme(localStorage.getItem("gp-theme") ?? "dark");
        setSide(localStorage.getItem("gp-side") ?? "open");
      } catch (error) {
        console.warn("[GrePurpl] Could not restore dashboard preferences:", error);
      }
    });

    const initialize = async () => {
      try {
        const authClient = safeSupabase();
        if (!authClient) return;
        const { data, error } = await authClient.auth.getSession();
        if (error) throw error;
        if (!data.session) {
          router.replace("/login");
          return;
        }
        if (cancelled) return;

        setEmail(data.session.user.email ?? "");
        const claim = new URLSearchParams(window.location.search).get("claim");
        if (claim) {
          const result = await api(`/v1/public/scans/${claim}/claim`, { method: "POST" });
          if (cancelled) return;
          setFlash(result.ok ? "Your scan was added to your account." : "We couldn’t attach that scan.");
          router.replace("/dashboard");
        }

        const roster = await api<{ agents: Agent[] }>("/v1/agents", {}, false);
        if (cancelled) return;
        if (roster.data?.agents) setAgents(roster.data.agents);
        await refresh();
      } catch (error) {
        console.error("[GrePurpl] Dashboard initialization failed:", error);
        if (!cancelled) setFlash("We couldn’t fully load your dashboard. Check your connection and retry.");
      } finally {
        // A failed API request must never leave the page on an endless loading screen.
        if (!cancelled) setReady(true);
      }
    };

    void initialize();
    return () => { cancelled = true; };
  }, [refresh, router]);

  const pending = audits.some(PENDING);
  useEffect(() => {
    if (!pending) return;
    const t = setInterval(refresh, 4000);
    return () => clearInterval(t);
  }, [pending, refresh]);

  const openId = view === "audit" ? params.get("id") : audits.find((a) => a.status === "completed")?.audit_id;
  useEffect(() => {
    if (!openId || !safeSupabase()) return;
    let cancelled = false;
    (async () => {
      try {
        const [r, f, d] = await Promise.all([
          api<Report>(`/v1/audits/${openId}`),
          api<{ findings: Finding[] }>(`/v1/audits/${openId}/findings`),
          api<Diff>(`/v1/audits/${openId}/diff`),
        ]);
        if (cancelled) return;
        if (r.ok && r.data) setDetail({ id: openId, report: r.data, findings: f.data?.findings ?? [], diff: d.data });
        else setFlash("We couldn’t load that audit.");
      } catch (error) {
        console.error("[GrePurpl] Audit detail loading failed:", error);
        if (!cancelled) setFlash("We couldn’t load that audit.");
      }
    })();
    return () => { cancelled = true; };
  }, [openId]);

  async function act(path: string, init: RequestInit, done: string) {
    if (demo) { setFlash("Preview mode: connect the API to use this action."); return false; }
    const r = await api(path, init);
    setFlash(r.ok ? done : r.status === 429 ? "Limit reached. Try again later." : "That didn’t work. Check your input and try again.");
    await refresh();
    return r.ok;
  }

  async function startScan(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const url = String(form.get("url")).trim();
    const every = Number(form.get("every"));
    if (!GITHUB.test(url)) return setFlash("Paste a repository URL like https://github.com/owner/repo");
    const ok = await act("/v1/audits", { method: "POST", body: JSON.stringify({ repository_url: url }) }, "Scan started. It appears below as it runs.");
    if (ok && every) await act("/v1/schedules", { method: "POST", body: JSON.stringify({ repository_url: url, interval_hours: every }) }, "Scan started and monitoring is on.");
    if (ok) router.push("/dashboard?v=audits");
  }

  async function upload(file?: File) {
    if (file && (await act(`/v1/audits/zip?name=${encodeURIComponent(file.name)}`, { method: "POST", headers: { "Content-Type": "application/zip" }, body: file }, "Archive uploaded. The scan has started."))) router.push("/dashboard?v=audits");
  }

  function exportReport() {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([JSON.stringify(detail, null, 2)], { type: "application/json" }));
    a.download = `grepurpl-${detail?.report.repository.replace(/\W+/g, "-")}.json`;
    a.click();
  }

  const latest = detail && detail.id === openId ? detail : null;
  const counts = SEVERITY.map((s) => [s, latest?.findings.filter((f) => f.severity.toLowerCase() === s).length ?? 0] as const);
  const sorted = [...(latest?.findings ?? [])].sort((a, b) => SEVERITY.indexOf(a.severity.toLowerCase()) - SEVERITY.indexOf(b.severity.toLowerCase()));

  const scanForm = (
    <section className="panel">
      <h2>Scan a repository</h2>
      <p>Paste a GitHub link or drop a .zip. Your code is read, never executed.</p>
      <form className="line" onSubmit={startScan}>
        <input name="url" aria-label="Repository URL" placeholder="https://github.com/owner/repo" required />
        <select name="every" aria-label="Monitoring"><option value="0">Scan once</option><option value="24">Then every day</option><option value="168">Then every week</option></select>
        <button className="b">Start scan</button>
      </form>
      <label className="drop" onDragOver={(e) => e.preventDefault()} onDrop={(e) => { e.preventDefault(); upload(e.dataTransfer.files[0]); }}>
        Drop a .zip here, or click to choose one<input type="file" accept=".zip" hidden onChange={(e) => upload(e.target.files?.[0])} />
      </label>
    </section>
  );

  const list = (rows: Audit[]) => rows.length === 0 ? <p>No scan yet.</p> : (
    <ul className="rows">{rows.map((a) => (
      <li key={a.audit_id}><button disabled={a.status !== "completed"} onClick={() => go("audit", a.audit_id)}>
        <span><b>{a.repository}</b><small>{a.source_kind} · {date(a.created_at)}{a.error ? ` · ${a.error}` : ""}</small></span><em className={`st ${a.status}`}>{a.status}</em>
      </button></li>
    ))}</ul>
  );

  const findings = (rows: Finding[]) => rows.length === 0 ? <p>No finding from the completed checks. That is not proof the code is secure.</p> : (
    <div>{rows.map((f, i) => {
      const where = `${f.evidence.file_path}${f.evidence.start_line ? `:${f.evidence.start_line}` : ""}`;
      const fix = f.package && f.fixed_versions?.length ? `Set ${f.package} to ${f.fixed_versions[0]} in ${f.evidence.file_path}` : "";
      return (
        <details key={i} className="finding">
          <summary><em className={`sev ${f.severity.toLowerCase()}`}>{f.severity}</em><span><b>{f.title}</b><small>{where} · {f.evidence.source}</small></span></summary>
          <p>{f.description}</p>
          <div className="fix"><b>{fix ? "Suggested fix" : "Next step"}</b><p>{fix || `Review ${where}, change it, then scan again to verify.`}</p>
            <button className="b ghost" onClick={() => navigator.clipboard.writeText(`${f.title}\n${where}\n${fix || f.description}`).then(() => setFlash("Copied. Paste it into your coding agent."))}>Copy for my coding agent</button></div>
        </details>
      );
    })}</div>
  );

  const views: Record<string, React.ReactNode> = {
    overview: audits.length === 0 ? (<>
      <section className="panel"><h2>Three steps to your first proof</h2><ol><li>Scan a repository.</li><li>Fix what matters first.</li><li>Scan again and compare.</li></ol></section>{scanForm}</>) : (<>
      <section className="panel focus">
        <small>Start here</small>
        <h2>{sorted[0] ? sorted[0].title : latest ? "Nothing to fix in the latest scan" : "Waiting for a completed scan"}</h2>
        <p>{sorted[0] ? `${sorted[0].severity} · ${sorted[0].evidence.file_path} · ${latest?.report.repository}` : "Results appear here automatically."}</p>
        {latest && <button className="b" onClick={() => go("audit", latest.id)}>Review and fix</button>}
      </section>
      <div className="stats">{counts.slice(0, 4).map(([s, n]) => <div key={s} className="panel"><em className={`sev ${s}`}>{s}</em><strong>{n}</strong></div>)}</div>
      <div className="two">
        <section className="panel"><h2>Since the previous scan</h2>
          {latest?.diff?.previous_audit_id ? <div className="delta"><span><strong>{latest.diff.resolved?.length ?? 0}</strong>resolved</span><span><strong>{latest.diff.new?.length ?? 0}</strong>new</span><span><strong>{latest.diff.unchanged ?? 0}</strong>unchanged</span></div> : <p>Scan the same repository again to see what your fix closed.</p>}</section>
        <section className="panel"><h2>Monitoring</h2><p>{schedules.filter((s) => s.enabled).length} {schedules.filter((s) => s.enabled).length === 1 ? "repository" : "repositories"} watched.</p><button className="b ghost" onClick={() => go("monitoring")}>Manage</button></section>
      </div>
      <section className="panel"><h2>Recent scans</h2>{list(audits.slice(0, 4))}</section></>),
    scan: scanForm,
    audits: <section className="panel"><h2>All scans</h2><p>Open a completed scan to see its findings and how to fix them.</p>{list(audits)}</section>,
    audit: !latest ? <p>Loading…</p> : (<>
      <section className="panel">
        <div className="line between"><h2>{latest.report.repository}</h2><button className="b ghost" onClick={exportReport}>Export report</button></div>
        <p>{latest.report.score.score_status === "ready" ? "Score ready." : "Score withheld until every check has run and findings are confirmed."}</p>
        {latest.diff?.previous_audit_id && <p>Since the previous scan: {latest.diff.resolved?.length ?? 0} resolved, {latest.diff.new?.length ?? 0} new, {latest.diff.unchanged ?? 0} unchanged.</p>}
      </section>
      <section className="panel"><h2>Findings ({sorted.length})</h2>{findings(sorted)}</section>
      <section className="panel"><h2>What this scan did not cover</h2><ul>{latest.report.limitations.map((l) => <li key={l}>{l}</li>)}</ul></section></>),
    monitoring: <section className="panel"><h2>Watched repositories</h2><p>Add one from New scan by choosing a daily or weekly rhythm.</p>
      <ul className="rows">{schedules.map((s) => <li key={s.id} className="line between"><span><b>{s.repository}</b><small>every {s.interval_hours} h · {s.enabled ? `next ${date(s.next_run_at)}` : "paused"}</small></span>
        <span className="line"><button className="b ghost" onClick={() => act(`/v1/schedules/${s.id}`, { method: "PATCH", body: JSON.stringify({ enabled: !s.enabled }) }, "Updated.")}>{s.enabled ? "Pause" : "Resume"}</button>
          <button className="b ghost" onClick={() => act(`/v1/schedules/${s.id}`, { method: "DELETE" }, "Removed.")}>Remove</button></span></li>)}</ul>
      <button className="b" onClick={() => go("scan")}>Add a repository</button></section>,
    inbox: <section className="panel"><h2>Ask the team</h2>
      <div className="chat">{messages.map((m) => <div key={m.id} className={m.sender === "user" ? "me" : ""}>{m.sender !== "user" && <img src={agentImg(m.sender)} alt={m.sender} />}<p>{m.body}</p></div>)}</div>
      <div className="line">{["what changed?", "status"].map((q) => <button key={q} className="b ghost" onClick={() => act("/v1/inbox", { method: "POST", body: JSON.stringify({ message: q }) }, "")}>{q}</button>)}</div>
      <form className="line" onSubmit={(e) => { e.preventDefault(); const el = e.currentTarget; const message = String(new FormData(el).get("m")).trim(); if (message) act("/v1/inbox", { method: "POST", body: JSON.stringify({ message }) }, "").then((ok) => ok && el.reset()); }}>
        <input name="m" aria-label="Message" placeholder="scan https://github.com/owner/repo every 12h" maxLength={2000} /><button className="b">Send</button></form></section>,
    team: <div className="two">{agents.map((a) => <section key={a.key} className="panel agent"><img src={agentImg(a.key)} alt="" /><h2>{a.team}</h2><p>{a.role}. {a.tagline}</p>
      {a.can_do_now.length > 0 && <><b>Today</b><ul>{a.can_do_now.map((x) => <li key={x}>{x}</li>)}</ul></>}{a.coming.length > 0 && <><b>Coming</b><ul>{a.coming.map((x) => <li key={x}>{x}</li>)}</ul></>}</section>)}</div>,
    integrations: <>
      <section className="panel"><h2>Your coding agent (MCP)</h2><p>Runs on your machine. Install the project, then add the server.</p><pre>claude mcp add grepurpl -- grepurpl-mcp</pre><Link href="/docs">Full setup guide</Link></section>
      <section className="panel"><h2>Pull request check (GitHub Actions)</h2><pre>{"jobs:\n  grepurpl:\n    uses: christopherdikesa/grepurpl/.github/workflows/grepurpl-security.yml@main"}</pre></section></>,
    settings: <>
      <section className="panel"><h2>Account</h2><p>{email}</p><button className="b ghost" onClick={async () => { await safeSupabase()?.auth.signOut(); router.push("/"); }}>Sign out</button></section>
      <section className="panel"><h2>Appearance</h2><div className="line">{["dark", "light"].map((t) => <button key={t} className={theme === t ? "b" : "b ghost"} onClick={() => pref("theme", t)}>{t === "dark" ? "Dark" : "Light"}</button>)}</div></section>
      <section className="panel"><h2>Sidebar</h2><div className="line">{[["open", "Expanded"], ["rail", "Collapsed"], ["hover", "Expand on hover"]].map(([v, l]) => <button key={v} className={side === v ? "b" : "b ghost"} onClick={() => pref("side", v)}>{l}</button>)}</div></section>
      <section className="panel"><h2>Plan</h2><p>Billing is not live during the preview.</p><Link href="/pricing">See plans</Link></section></>,
  };
  const current = view === "audit" ? "audits" : view;

  if (!ready) return <div className="dash" data-theme={theme}><p className="loading">Loading your dashboard…</p></div>;
  return (
    <div className="dash" data-theme={theme} data-side={side}>
      {drawer && <button className="veil" aria-label="Close menu" onClick={() => setDrawer(false)} />}
      <aside data-drawer={drawer || undefined}>
        <Link href="/" className="brand"><img src="/landing/icon.png" alt="" /><span>grepurpl</span></Link>
        <div className="full"><BranchedMenu key={current} items={MENU} defaultOpen={[0, 1, 2]} defaultActive={current} onSelect={(v: string) => go(v)} color="var(--ink)" accentColor="var(--accent)" lineColor="var(--line)" width={228} indent={34} /></div>
        <nav className="mini">{PAGES.map((p) => <button key={p.value} title={p.label} aria-label={p.label} aria-current={p.value === current} onClick={() => go(p.value)}>{p.icon}</button>)}</nav>
        <button className="mode" onClick={() => pref("side", side === "open" ? "rail" : side === "rail" ? "hover" : "open")} title="Change sidebar mode"><PanelLeft size={16} /><span>{side === "open" ? "Expanded" : side === "rail" ? "Collapsed" : "On hover"}</span></button>
      </aside>
      <main>
        <header>
          <button className="icon burger" aria-label="Menu" onClick={() => setDrawer(true)}><Menu size={18} /></button>
          <h1>{PAGES.find((p) => p.value === current)?.label ?? "Overview"}</h1>
          <button className="icon" aria-label="Switch theme" onClick={() => pref("theme", theme === "dark" ? "light" : "dark")}>{theme === "dark" ? <Sun size={18} /> : <Moon size={18} />}</button>
          <button className="b" onClick={() => go("scan")}>New scan</button>
        </header>
        <div className="content">
          {demo && <p className="flash">Preview with sample data: sign-in is not configured.</p>}
          {flash && <p className="flash" role="status">{flash}</p>}
          {views[view] ?? views.overview}
        </div>
      </main>
    </div>
  );
}

export default function Page() {
  return <Suspense><Dashboard /></Suspense>;
}
