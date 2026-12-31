/* eslint-disable @next/next/no-img-element */
"use client";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useRef, useState } from "react";
import { Activity, Bug, ShieldCheck, FolderGit2, Home, Menu, MessagesSquare, Moon, PanelLeft, Plug, Settings, Sun, BookOpen, Bot, GitBranch, FileText, TrendingUp, Download, Bell, History, Users, CreditCard, ClipboardCheck, ListTodo, Radio, Workflow, Globe, Webhook } from "lucide-react";
import BranchedMenu from "../../landing/rb/BranchedMenu";
import { agentImg } from "@/lib/agents";
import { api } from "@/lib/api";
import { supabase } from "@/lib/supabase";
import { SAMPLE, type Agent, type Audit, type Detail, type Diff, type Finding, type Message, type Repo, type Report, type Schedule } from "./data";
import { Explorer, Overview, Palette, rowsOf, SEV } from "./pro";
import { clearScan, loadScan } from "@/lib/publicScan";
import ScanArena from "./ScanArena";
import ScanForm from "./ScanForm";
import GradientASCII from "../../landing/rb/GradientASCII";
import "@fontsource-variable/geist";
import "@fontsource-variable/geist-mono";
import "./dashboard.css";
import "./pro.css";
import { buildReportHtml } from "./report";

const icon = (I: typeof Home) => <I size={16} />;
const MENU = [
  { label: "Workspace", icon: Home, children: [
    { value: "overview", label: "Overview", icon: icon(Home) },
    { value: "audits", label: "Projects", icon: icon(FolderGit2) },
    { value: "findings", label: "Findings", icon: icon(Bug) },
    { value: "verify", label: "Fix and verify", icon: icon(ShieldCheck) },
  ] },
  { label: "AI Operations", icon: Bot, children: [
    { value: "inbox", label: "Ask the team", icon: icon(MessagesSquare) },
    { value: "agent-activity", label: "Agent activity", icon: icon(Activity) },
    { value: "tasks", label: "Security work queue", icon: icon(ListTodo) },
    { value: "approvals", label: "Fix review queue", icon: icon(ClipboardCheck) },
  ] },
  { label: "Monitoring", icon: Activity, children: [
    { value: "monitoring", label: "Continuous scans", icon: icon(Radio) },
    { value: "alerts", label: "Alerts", icon: icon(Bell) },
    { value: "security-events", label: "Security events", icon: icon(Workflow) },
    { value: "scan-history", label: "Scan history", icon: icon(History) },
  ] },
  { label: "Integrations", icon: Plug, children: [
    { value: "github", label: "GitHub", icon: icon(GitBranch) },
    { value: "github-actions", label: "GitHub Actions", icon: icon(GitBranch) },
    { value: "mcp", label: "MCP", icon: icon(Bot) },
    { value: "repositories", label: "Scanned repositories", icon: icon(FolderGit2) },
  ] },
  { label: "Reports", icon: FileText, children: [
    { value: "security-reports", label: "Security reports", icon: icon(FileText) },
    { value: "risk-trends", label: "Risk trends", icon: icon(TrendingUp) },
    { value: "remediation-performance", label: "Remediation performance", icon: icon(Activity) },
    { value: "evidence", label: "Exportable evidence", icon: icon(Download) },
  ] },
  { label: "Setup", icon: Settings, children: [
    { value: "team-access", label: "Team and access", icon: icon(Users) },
    { value: "settings", label: "Settings", icon: icon(Settings) },
    { value: "billing", label: "Billing and plan", icon: icon(CreditCard) },
  ] },
];
const PAGES = MENU.flatMap((m) => m.children);
const ENGINES = [["semgrep", "Semgrep", "SAST · code patterns"], ["trivy", "Trivy", "SCA · vulnerable dependencies"], ["osv", "OSV-Scanner", "SCA · offline dependency advisories"], ["gitleaks", "Gitleaks", "Secrets · exposed secrets"], ["hardening", "Hardening", "Infra · CI/CD and configuration"], ["checkov", "Checkov", "IaC · policy checks"], ["zizmor", "Zizmor", "CI · GitHub Actions security"], ["guarddog", "GuardDog", "Supply chain · malicious packages"], ["ai_review", "AI review", "Sends your code to an external AI"]];
const DEFAULT_REPOSITORY_ENGINES = ["semgrep", "trivy", "gitleaks"];
const repoUrl = (r: string) => r.startsWith("http") ? r : `https://github.com/${r}`;
const GITHUB = /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+?(\.git)?\/?$/;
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


/** Bound slow auth/API calls so the dashboard never waits indefinitely. */
function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = window.setTimeout(() => reject(new Error(`Request timed out after ${ms}ms`)), ms);
    promise.then(
      (value) => { window.clearTimeout(timer); resolve(value); },
      (error) => { window.clearTimeout(timer); reject(error); },
    );
  });
}

function openAuditPdf(detail: Detail, existingPopup?: Window): boolean {
  const popup = existingPopup ?? window.open("", "_blank");
  if (!popup) return false;
  popup.document.open();
  popup.document.write(buildReportHtml(detail));
  popup.document.close();
  return true;
}

function DashboardSkeleton() {
  return (
    <div className="dashboard-skeleton" aria-label="Loading dashboard content" aria-busy="true">
      <div className="skeleton-stats">
        {Array.from({ length: 4 }, (_, i) => <div className="skeleton-card" key={i}><i /><b /><span /></div>)}
      </div>
      <div className="skeleton-columns">
        <section className="skeleton-card skeleton-large"><i /><b /><span /><span /><span /><span /></section>
        <section className="skeleton-card skeleton-large"><i /><b /><span /><span /><span /></section>
      </div>
      <span className="sr-only">Loading your workspace data</span>
    </div>
  );
}


type SecurityEventProject = Detail;
function SecurityEventsView({ projects, audits, loading, error, onOpenAudit }: { projects: Detail[]; audits: Audit[]; loading: boolean; error: string; onOpenAudit: (id: string) => void }) {
  type FindingRow = Finding & { guidance?: { why_it_matters: string; how_to_fix: string }; audit_id: string; repository: string; created_at: string | null; lifecycle_status: "open" | "fixed" | "ignored"; ignore_reason?: string | null };
  const [tab, setTab] = useState<"findings" | "coverage" | "activity">("findings");
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("all");
  const [status, setStatus] = useState("all");
  const [group, setGroup] = useState(false);
  const [showExamples, setShowExamples] = useState(true);
  const [page, setPage] = useState(0);
  const [findingRows, setFindingRows] = useState<FindingRow[]>([]);
  const [total, setTotal] = useState(0);
  const [counts, setCounts] = useState({ open: 0, fixed: 0, ignored: 0 });
  const [findingsLoading, setFindingsLoading] = useState(true);
  const [findingsError, setFindingsError] = useState("");
  const [selected, setSelected] = useState<FindingRow | null>(null);
  const [ignoreReason, setIgnoreReason] = useState("");
  const [actionBusy, setActionBusy] = useState(false);
  const [actionError, setActionError] = useState("");
  const pageSize = 25;
  const loadFindings = useCallback(async (nextPage = page) => {
    setFindingsLoading(true);
    setFindingsError("");
    const params = new URLSearchParams({ limit: String(pageSize), offset: String(nextPage * pageSize), include_test_demo: String(showExamples) });
    if (severity !== "all") params.set("severity", severity);
    if (status !== "all") params.set("status", status);
    if (search.trim()) params.set("q", search.trim());
    const response = await api<{ findings: FindingRow[]; total: number; counts: { open: number; fixed: number; ignored: number } }>(`/v1/findings?${params.toString()}`);
    if (!response.ok || !response.data) {
      setFindingsError(response.status === 404 ? "Findings API is not available on the deployed backend yet." : "Could not load findings. Check the API deployment and database migration.");
      setFindingRows([]);
      setTotal(0);
      setFindingsLoading(false);
      return false;
    }
    setFindingRows(response.data.findings ?? []);
    setTotal(response.data.total ?? 0);
    setCounts(response.data.counts ?? { open: 0, fixed: 0, ignored: 0 });
    setFindingsLoading(false);
    return true;
  }, [page, severity, status, search, showExamples]);
  useEffect(() => { void loadFindings(page); }, [loadFindings, page]);
  const latest = [...projects].sort((a,b) => (audits.find(x=>x.audit_id===b.id)?.created_at ?? "").localeCompare(audits.find(x=>x.audit_id===a.id)?.created_at ?? ""))[0];
  const latestCoverage = latest?.report.coverage;
  const failed = Number(latestCoverage?.failed_checks ?? 0), skipped = Number(latestCoverage?.skipped_checks ?? 0);
  const pathKind = (path: string) => { const parts = path.split(String.fromCharCode(92)).join("/").toLowerCase().split("/"); return parts.includes("tests") ? "Test file" : parts.some(part => ["examples", "benchmarks"].includes(part)) ? "Demo file" : ""; };
  const severityRank = (value: string) => (({ critical: 0, high: 1, medium: 2, low: 3, info: 4 } as Record<string, number>)[value.toLowerCase()] ?? 5);
  const grouped = group ? findingRows.reduce((acc, row) => {
    const rule = row.evidence?.rule_id;
    if (!rule) { acc.push({ ...row, __count: 1 } as FindingRow & { __count: number }); return acc; }
    const key = row.audit_id + "|" + rule + "|" + (row.evidence?.file_path ?? "");
    const existing = acc.find(x => (x as FindingRow & { __key?: string }).__key === key) as (FindingRow & { __count?: number; __key?: string }) | undefined;
    if (existing) existing.__count = (existing.__count ?? 1) + 1;
    else acc.push(Object.assign({}, row, { __key: key, __count: 1 }));
    return acc;
  }, [] as Array<FindingRow & { __count?: number; __key?: string }>) : findingRows;
  const pageCount = Math.max(1, Math.ceil(total / pageSize));
  const activity = audits.slice().sort((a,b)=>b.created_at.localeCompare(a.created_at));
  const coverageRows = projects.flatMap(p => {
    const coverage=p.report.coverage;
    return coverage ? [{id:p.id,repo:p.report.repository,failed:Number(coverage.failed_checks ?? 0),skipped:Number(coverage.skipped_checks ?? 0),executed:Number(coverage.executed_checks ?? 0),applicable:Number(coverage.applicable_checks ?? 0)}] : [];
  });
  const changeLifecycle = async (nextStatus: "open" | "fixed" | "ignored") => {
    if (!selected) return;
    if (nextStatus === "ignored" && !ignoreReason.trim()) { setActionError("Provide a reason before ignoring this finding."); return; }
    setActionBusy(true);
    setActionError("");
    const response = await api<{ lifecycle_status: "open" | "fixed" | "ignored"; ignore_reason?: string | null }>(`/v1/audits/${selected.audit_id}/findings/${encodeURIComponent(selected.finding_id ?? "")}/lifecycle`, {
      method: "PATCH",
      body: JSON.stringify({ status: nextStatus, reason: nextStatus === "ignored" ? ignoreReason.trim() : null }),
    });
    if (!response.ok || !response.data) {
      setActionError(response.status === 404 ? "This finding could not be found. Refresh the page." : "The status change could not be saved.");
      setActionBusy(false);
      return;
    }
    setSelected({ ...selected, lifecycle_status: response.data.lifecycle_status, ignore_reason: response.data.ignore_reason ?? null });
    setIgnoreReason("");
    await loadFindings(page);
    setActionBusy(false);
  };
  return <div className="security-events">
    {error && <div className="se-load-error" role="alert">{error}</div>}
    {loading && <div className="se-loading" aria-live="polite">Loading security events…</div>}
    {latest && (failed > 0 || skipped > 0) && <div className="se-incomplete"><div><b>This report is incomplete</b><span>{failed} failed checks · {skipped} skipped checks</span></div><button onClick={() => setTab("coverage")}>Review coverage</button></div>}
    <nav className="se-tabs" aria-label="Security event views">
      <button className={tab==="findings"?"active":""} onClick={()=>setTab("findings")}>Findings <span>{counts.open}</span></button>
      <button className={tab==="coverage"?"active":""} onClick={()=>setTab("coverage")}>Coverage</button>
      <button className={tab==="activity"?"active":""} onClick={()=>setTab("activity")}>Scan activity</button>
    </nav>
    {tab==="findings" && <>
      <div className="se-toolbar">
        <input aria-label="Search findings" placeholder="Search rule or file…" value={search} onChange={e=>{setSearch(e.target.value);setPage(0);}} />
        <select aria-label="Severity" value={severity} onChange={e=>{setSeverity(e.target.value);setPage(0);}}><option value="all">All severities</option>{["critical","high","medium","low","info","unknown"].map(x=><option key={x} value={x}>{x==="unknown"?"Unrated":x[0].toUpperCase()+x.slice(1)}</option>)}</select>
        <select aria-label="Lifecycle status" value={status} onChange={e=>{setStatus(e.target.value);setPage(0);}}><option value="all">All statuses</option>{["open","fixed","ignored"].map(x=><option key={x} value={x}>{x[0].toUpperCase()+x.slice(1)}</option>)}</select>
        <label><input type="checkbox" checked={group} onChange={e=>setGroup(e.target.checked)} /> Group by rule</label>
        <label><input type="checkbox" checked={showExamples} onChange={e=>{setShowExamples(e.target.checked);setPage(0);}} /> Show test and demo files</label>
      </div>
      {findingsError && <div className="se-load-error" role="alert"><span>{findingsError}</span><button disabled={findingsLoading} onClick={()=>void loadFindings(page)}>Retry</button></div>}
      <div className="se-table-wrap"><table className="se-table"><thead><tr><th>Severity</th><th>Finding</th><th>Location</th><th>Status</th></tr></thead><tbody>
        {[...grouped].sort((a,b)=>severityRank(a.severity)-severityRank(b.severity) || a.title.localeCompare(b.title)).map((row,i)=>{const path=row.evidence?.file_path ?? "—"; const kind=pathKind(path); return <tr key={row.audit_id+":"+String(row.finding_id ?? i)} onClick={()=>{setSelected(row);setActionError("");setIgnoreReason(row.ignore_reason ?? "");}} tabIndex={0} onKeyDown={e=>{if(e.key==="Enter")setSelected(row);}}>
          <td><span className={"se-severity "+(row.severity.toLowerCase()==="unknown"?"unrated":row.severity.toLowerCase())}>{row.severity.toLowerCase()==="unknown"?"Unrated":row.severity}</span></td>
          <td><b>{row.title}</b>{((row as FindingRow & {__count?:number}).__count ?? 0)>1 && <small className="se-count">×{(row as FindingRow & {__count?:number}).__count}</small>}</td>
          <td><code>{path}</code>{kind && <small className="se-file-kind">{kind}</small>}</td>
          <td><span className={"se-status lifecycle-"+row.lifecycle_status}>{row.lifecycle_status}</span></td>
        </tr>;})}
      </tbody></table>{findingsLoading && <div className="se-empty">Loading findings…</div>}{!findingsLoading && !grouped.length && <div className="se-empty">{findingsError || "No findings match these filters."}</div>}</div>
      <footer className="se-pagination"><span>{total} findings · Page {page+1} of {pageCount} · {counts.open} open / {counts.fixed} fixed / {counts.ignored} ignored</span><div><button disabled={page===0 || findingsLoading} onClick={()=>setPage(x=>Math.max(0,x-1))}>Previous</button><button disabled={page+1>=pageCount || findingsLoading} onClick={()=>setPage(x=>Math.min(pageCount-1,x+1))}>Next</button></div></footer>
    </>}
    {tab==="coverage" && <section className="se-panel"><h3>Scan coverage</h3>{coverageRows.length ? <table className="se-table"><thead><tr><th>Repository</th><th>Executed</th><th>Applicable</th><th>Failed</th><th>Skipped</th></tr></thead><tbody>{coverageRows.map(x=><tr key={x.id}><td>{x.repo}</td><td>{x.executed}</td><td>{x.applicable}</td><td>{x.failed}</td><td>{x.skipped}</td></tr>)}</tbody></table> : <p>Coverage metrics are not available in the loaded reports.</p>}</section>}
    {tab==="activity" && <section className="se-panel"><h3>Scan activity</h3>{activity.length ? <ul className="se-activity">{activity.map(a=><li key={a.audit_id}><span><b>{a.repository}</b><small>{a.created_at ? date(a.created_at) : "—"}</small></span><span className={"se-status "+a.status}>{a.status}</span><button onClick={()=>onOpenAudit(a.audit_id)}>Open report</button></li>)}</ul> : <p>No scan activity available.</p>}</section>}
    {selected && <><button className="se-backdrop" aria-label="Close finding details" onClick={()=>setSelected(null)} /><aside className="se-detail" aria-label="Finding details"><button className="se-close" onClick={()=>setSelected(null)}>Close</button><span className={"se-severity "+selected.severity.toLowerCase()}>{selected.severity}</span><h2>{selected.title}</h2><p className="se-repo">{selected.repository}</p><code>{selected.evidence?.file_path ?? "—"}{selected.evidence?.start_line ? ":"+selected.evidence.start_line : ""}</code><p className="se-detail-meta">Detection evidence: {selected.status ?? "Unrated"}</p>{selected.description && <section><h3>Detection details</h3><p>{selected.description}</p></section>}{selected.guidance ? <><section><h3>Why it matters</h3><p>{selected.guidance.why_it_matters}</p></section><section><h3>How to fix it</h3><p>{selected.guidance.how_to_fix}</p></section></> : null}<section><h3>Finding status</h3><p>This is a workflow status you set; it does not change the scanner's evidence status or independently verify a fix.</p><div className="se-actions"><button disabled={actionBusy || selected.lifecycle_status==="fixed"} onClick={()=>void changeLifecycle("fixed")}>{actionBusy?"Saving…":"Mark as fixed"}</button>{selected.lifecycle_status!=="open" && <button disabled={actionBusy} onClick={()=>void changeLifecycle("open")}>Reopen</button>}</div>{selected.lifecycle_status!=="ignored" && <div className="se-ignore"><label htmlFor="se-ignore-reason">Reason for ignoring</label><textarea id="se-ignore-reason" value={ignoreReason} onChange={e=>setIgnoreReason(e.target.value)} placeholder="Explain why this finding is being ignored…" maxLength={1000}/><button disabled={actionBusy || !ignoreReason.trim()} onClick={()=>void changeLifecycle("ignored")}>Ignore with reason</button></div>}{selected.ignore_reason && <p className="se-ignore-saved"><b>Ignore reason:</b> {selected.ignore_reason}</p>}{actionError && <p className="se-load-error" role="alert">{actionError}</p>}</section></aside></>}
  </div>;
}

function Dashboard() {
  const router = useRouter();
  const params = useSearchParams();
  const view = params.get("v") ?? "overview";
  const client = safeSupabase();
  const demo = !client;
  const [ready, setReady] = useState(demo);
  const [dataLoaded, setDataLoaded] = useState(demo);
  const [dashboardError, setDashboardError] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const refreshInFlight = useRef(false);
  const [email, setEmail] = useState(demo ? "preview@example.com" : "");
  const [audits, setAudits] = useState<Audit[]>(demo ? SAMPLE.audits : []);
  const [schedules, setSchedules] = useState<Schedule[]>(demo ? SAMPLE.schedules : []);
  const [messages, setMessages] = useState<Message[]>(demo ? SAMPLE.messages : []);
  const [agents, setAgents] = useState<Agent[]>(demo ? SAMPLE.agents : []);
  const [loaded, setDetail] = useState<Detail | null>(null);
  const detail = demo ? SAMPLE.projects.find((p) => p.id === params.get("id")) ?? SAMPLE.detail : loaded;
  const [flash, setFlash] = useState("");
  const [prBusy, setPrBusy] = useState<string | null>(null);
  const [prFor, setPrFor] = useState("");
  const [prLinks, setPrLinks] = useState<Record<string, string>>({});
  const [github, setGithub] = useState<{ configured: boolean; installed: boolean; installation_count: number; uninstall_url: string | null; repositories: Repo[] } | null>(null);
  const [githubActivityRepo, setGithubActivityRepo] = useState("");
  const [githubActivity, setGithubActivity] = useState<{
    repository: string;
    pull_requests: Array<{ number: number; title: string; url: string; state: string; draft: boolean; merged: boolean; updated_at: string; head_sha: string }>;
    workflow_runs: Array<{ id: number; name: string; display_title: string; url: string; status: string; conclusion: string | null; event: string; updated_at: string; head_branch: string }>;
    ci_available: boolean;
    ci_message: string | null;
  } | null>(null);
  const [githubActivityLoading, setGithubActivityLoading] = useState(false);
  const githubReturn = useRef(false);
  const [projects, setProjects] = useState<Detail[]>(demo ? SAMPLE.projects : []);
  const [query, setQuery] = useState("");
  const [palette, setPalette] = useState(false);
  const [focus, setFocus] = useState("");
  const closePalette = useCallback(() => setPalette(false), []);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setPalette((v) => !v); } };
    addEventListener("keydown", onKey);
    return () => removeEventListener("keydown", onKey);
  }, []);
  const [theme, setTheme] = useState("dark");
  const [side, setSide] = useState("open");
  const [drawer, setDrawer] = useState(false);
  const [compactGroup, setCompactGroup] = useState<number | null>(null);
  const [alertModal, setAlertModal] = useState(false);
  const [alertEvents, setAlertEvents] = useState<string[]>(["scan_completed", "vulnerability_found"]);
  const [alertChannel, setAlertChannel] = useState("browser");
  const [alertDestination, setAlertDestination] = useState("");
  const [alertConfigured, setAlertConfigured] = useState(false);

  const go = (v: string, id?: string) => { setDrawer(false); setCompactGroup(null); setFlash(""); router.push(`/dashboard?v=${v}${id ? `&id=${id}` : ""}`); };
  const pref = (key: string, value: string) => { (key === "theme" ? setTheme : setSide)(value); try { localStorage.setItem(`gp-${key}`, value); } catch {} };
  useEffect(() => {
    const timer = window.setTimeout(() => {
      try {
        const saved = localStorage.getItem("gp-alerts");
        if (!saved) return;
        const config = JSON.parse(saved);
        setAlertEvents(Array.isArray(config.events) ? config.events : []);
        setAlertChannel(typeof config.channel === "string" ? config.channel : "browser");
        setAlertDestination(typeof config.destination === "string" ? config.destination : "");
        setAlertConfigured(true);
      } catch {}
    }, 0);
    return () => window.clearTimeout(timer);
  }, []);
  const saveAlerts = async () => { const config = { events: alertEvents, channel: alertChannel, destination: alertDestination }; try { if (alertChannel === "browser" && "Notification" in window && Notification.permission === "default") await Notification.requestPermission(); localStorage.setItem("gp-alerts", JSON.stringify(config)); setAlertConfigured(true); setAlertModal(false); setFlash(alertChannel === "browser" ? (("Notification" in window && Notification.permission === "granted") ? "Browser alerts enabled on this device." : "Preferences saved. Allow browser notifications in your browser settings to receive alerts.") : "Preferences saved. External delivery needs server-side provider credentials; no messages will be sent until those are configured."); } catch { setFlash("Could not save alert preferences."); } };

  const refresh = useCallback(async () => {
    if (!safeSupabase() || refreshInFlight.current) return;
    refreshInFlight.current = true;
    setRefreshing(true);
    const request = <T,>(path: string) => withTimeout(api<T>(path), 12000);
    try {
      // Secondary panels hydrate independently; the audit list controls the main view.
      const schedulesTask = request<{ schedules: Schedule[] }>("/v1/schedules")
        .then((result) => {
          if (result.ok && Array.isArray(result.data?.schedules)) setSchedules(result.data.schedules);
          else console.warn("[GrePurpl] Schedules are temporarily unavailable.");
        })
        .catch((error) => console.warn("[GrePurpl] Schedules request failed:", error));
      const inboxTask = request<{ messages: Message[] }>("/v1/inbox")
        .then((result) => {
          if (result.ok && Array.isArray(result.data?.messages)) setMessages([...result.data.messages].reverse());
          else console.warn("[GrePurpl] Inbox data is temporarily unavailable.");
        })
        .catch((error) => console.warn("[GrePurpl] Inbox request failed:", error));

      try {
        const a = await request<{ audits: Audit[] }>("/v1/audits?limit=100");
        if (a.ok && Array.isArray(a.data?.audits)) {
          setAudits(a.data.audits);
          setDashboardError("");
        } else {
          setDashboardError(a.status === 401
            ? "Your session may have expired. Sign in again, then retry."
            : "We couldn’t load your scans. Check your connection, then retry.");
        }
      } catch (error) {
        console.error("[GrePurpl] Audit list request failed:", error);
        setDashboardError("Dashboard scans could not be loaded. Check your connection, then retry.");
      } finally {
        // The primary workspace appears as soon as audits resolve, not when every panel does.
        setDataLoaded(true);
      }
      void Promise.allSettled([schedulesTask, inboxTask]);
    } finally {
      setRefreshing(false);
      refreshInFlight.current = false;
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
        if (!authClient) {
          setDashboardError("Authentication is unavailable. Refresh the page to try again.");
          setDataLoaded(true);
          return;
        }
        const { data, error } = await withTimeout(authClient.auth.getSession(), 8000);
        if (error) throw error;
        if (!data.session) {
          router.replace("/login");
          return;
        }
        if (cancelled) return;

        setEmail(data.session.user.email ?? "");
        // Render the application shell immediately after auth; data loads in parallel.
        setReady(true);
        void refresh();

        withTimeout(api<{ agents: Agent[] }>("/v1/agents", {}, false), 10000)
          .then((roster) => {
            if (!cancelled && roster.ok && Array.isArray(roster.data?.agents)) setAgents(roster.data.agents);
          })
          .catch((error) => console.warn("[GrePurpl] Agent roster unavailable:", error));

        // A scan started before signing in: from the link, or remembered by this browser.
        const claim = new URLSearchParams(window.location.search).get("claim") ?? loadScan()?.id;
        if (claim) {
          const result = await withTimeout(api(`/v1/public/scans/${claim}/claim`, { method: "POST" }), 12000);
          if (cancelled) return;
          if (result.ok || result.status === 404) clearScan();
          if (result.ok) {
            const list = await withTimeout(api<{ audits: Audit[] }>("/v1/audits?limit=100"), 12000);
            if (cancelled) return;
            const done = list.data?.audits?.some((x) => x.audit_id === claim && x.status === "completed");
            router.replace(done ? `/dashboard?v=audit&id=${claim}` : "/dashboard?v=audits");
          } else if (window.location.search.includes("claim=")) {
            setFlash("We couldn’t attach that scan.");
            router.replace("/dashboard");
          }
        }
      } catch (error) {
        console.error("[GrePurpl] Dashboard initialization failed:", error);
        if (!cancelled) {
          setDashboardError("We couldn’t verify your session or load the dashboard. Please retry.");
          setDataLoaded(true);
        }
      } finally {
        if (!cancelled) setReady(true);
      }
    };

    void initialize();
    return () => { cancelled = true; };
  }, [refresh, router]);

  useEffect(() => {
    if (!ready || !audits.length) return;
    try {
      const current = Object.fromEntries(audits.map((a) => [a.audit_id, a.status]));
      const key = "gp-audit-status";
      const previousRaw = localStorage.getItem(key);
      if (previousRaw) {
        const previous = JSON.parse(previousRaw) as Record<string, string>;
        const config = JSON.parse(localStorage.getItem("gp-alerts") ?? "{}") as { events?: string[]; channel?: string };
        if (config.channel === "browser" && "Notification" in window && Notification.permission === "granted") {
          for (const audit of audits) {
            const before = previous[audit.audit_id];
            const event = audit.status === "completed" && before && before !== "completed" ? "scan_completed"
              : audit.status === "failed" && before && before !== "failed" ? "scan_failed" : null;
            if (event && config.events?.includes(event)) new Notification(event === "scan_completed" ? "GrePurpl scan completed" : "GrePurpl scan failed", { body: audit.repository });
          }
        }
      }
      localStorage.setItem(key, JSON.stringify(current));
    } catch (error) {
      console.warn("[GrePurpl] Browser notification delivery failed:", error);
    }
  }, [audits, ready]);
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
      const [r, f, d] = await Promise.all([api<Report>(`/v1/audits/${openId}`), api<{ findings: Finding[] }>(`/v1/audits/${openId}/findings`), api<Diff>(`/v1/audits/${openId}/diff`)]);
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

  const newest = Object.values(Object.fromEntries([...audits].filter((a) => a.status === "completed").sort((a, b) => a.created_at.localeCompare(b.created_at)).map((a) => [a.repository, a.audit_id]))).slice(-100).join(",");
  useEffect(() => {
    if (!newest || !safeSupabase()) return;
    (async () => {
      const rows = await Promise.all(newest.split(",").map(async (id) => {
        const [r, f, d] = await Promise.all([api<Report>(`/v1/audits/${id}`), api<{ findings: Finding[] }>(`/v1/audits/${id}/findings`), api<Diff>(`/v1/audits/${id}/diff`)]);
        return r.data && f.data ? { id, report: r.data, findings: f.data.findings, diff: d.data } : null;
      }));
      setProjects(rows.filter((x): x is Detail => x !== null));
    })().catch((error) => console.error("[GrePurpl] Project loading failed:", error));
  }, [newest]);

  async function act(path: string, init: RequestInit, done: string) {
    if (demo) { setFlash("Preview mode: connect the API to use this action."); return false; }
    const r = await api(path, init);
    const detail = (r.data as { detail?: unknown } | null)?.detail;
    setFlash(r.ok ? done
      : r.status === 429 ? "Limit reached. Try again later."
      : r.status === 0 ? "Can’t reach the API. Check that it is running and that CORS allows this site."
      : `Request failed (${r.status}): ${typeof detail === "string" ? detail : "check your input and try again."}`);
    await refresh();
    return r.ok;
  }

  const loadGitHub = useCallback(async () => {
    if (!safeSupabase()) return;
    const result = await api<{ configured: boolean; installed: boolean; installation_count: number; uninstall_url: string | null; repositories: Repo[] }>("/v1/github");
    if (result.ok && result.data) {
      setGithub(result.data);
      setGithubActivityRepo((current) => result.data?.repositories.some((repository) => repository.full_name === current) ? current : result.data?.repositories[0]?.full_name || "");
    }
  }, []);
  useEffect(() => {
    if (!ready) return;
    const timer = window.setTimeout(() => void loadGitHub(), 0);
    const onFocus = () => void loadGitHub();
    window.addEventListener("focus", onFocus);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("focus", onFocus);
    };
  }, [ready, loadGitHub]);

  useEffect(() => {
    if (view !== "github-actions" || !githubActivityRepo || !safeSupabase()) return;
    let cancelled = false;
    const loadActivity = async () => {
      setGithubActivityLoading(true);
      const result = await api<NonNullable<typeof githubActivity>>(
        `/v1/github/activity?repository_name=${encodeURIComponent(githubActivityRepo)}`,
      );
      if (cancelled) return;
      if (result.ok && result.data) setGithubActivity(result.data);
      else {
        const detail = (result.data as unknown as { detail?: unknown } | null)?.detail;
        setFlash(typeof detail === "string" ? detail : "Could not load GitHub activity for this repository.");
      }
      setGithubActivityLoading(false);
    };
    void loadActivity();
    const timer = window.setInterval(() => void loadActivity(), 15000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [view, githubActivityRepo]);

  async function connectGitHub(mode: "install" | "authorize") {
    if (demo) return setFlash("Preview mode: connect the API to use this action.");
    const result = await api<{ url: string }>("/v1/github/connect", { method: "POST", body: JSON.stringify({ mode }) });
    if (result.ok && result.data?.url) return window.location.assign(result.data.url);
    const detail = (result.data as { detail?: unknown } | null)?.detail;
    setFlash(typeof detail === "string" ? detail : "Could not reach GitHub. Please retry.");
  }

  async function createDraftPr(auditId: string, resumed = false) {
    if (demo) {
      setFlash("Sign in and connect the API before creating a pull request.");
      return;
    }
    setPrBusy(auditId);
    setPrFor(auditId);
    const queued = await api<{ job_id: string; status: string }>(
      `/v1/audits/${auditId}/remediation/pr`,
      { method: "POST" },
    );
    const detail = (queued.data as { detail?: unknown } | null)?.detail;
    if (!queued.ok || !queued.data?.job_id) {
      if (
        !resumed && detail && typeof detail === "object" &&
        "code" in detail && detail.code === "github_app_installation_required" &&
        "install_url" in detail && typeof detail.install_url === "string"
      ) {
        setFlash("Redirecting to GitHub to install or configure GrePurpl for this repository…");
        window.location.assign(detail.install_url);
        return;
      }
      const message = typeof detail === "string"
        ? detail
        : detail && typeof detail === "object" && "message" in detail
          ? String(detail.message)
          : queued.status === 0
            ? "The API could not be reached."
            : `Could not queue remediation (${queued.status}).`;
      setFlash(message);
      setPrBusy(null);
      return;
    }

    const jobId = queued.data.job_id;
    setFlash("Remediation queued. GrePurpl is preparing and verifying the patch…");
    let failures = 0;
    let waiting = 0;
    for (let attempt = 0; attempt < 450; attempt += 1) {
      await new Promise<void>((resolve) => window.setTimeout(() => resolve(), 2000));
      const status = await api<{
        status: "queued" | "running" | "completed" | "failed";
        error?: string | null;
        result?: {
          pull_request_url: string;
          pull_request_number: number;
          branch: string;
          draft: boolean;
          verified_fixes: Array<{ package: string; from_version: string; to_version: string; file: string }>;
        } | null;
      }>(`/v1/remediation/jobs/${jobId}`);
      if (!status.ok || !status.data) {
        if (status.status === 404) {
          setFlash("Remediation job not found. Refresh the dashboard and retry if needed.");
          setPrBusy(null);
          return;
        }
        failures += 1;
        if (failures < 5) continue;
        setFlash("Remediation is still running. Click Create draft PR again to check its result.");
        setPrBusy(null);
        return;
      }
      failures = 0;
      if (status.data.status === "completed" && status.data.result?.pull_request_url) {
        const result = status.data.result;
        setPrLinks((current) => ({ ...current, [auditId]: result.pull_request_url }));
        setFlash(`Draft pull request #${result.pull_request_number} created. Review it on GitHub before merging.`);
        setPrBusy(null);
        return;
      }
      if (status.data.status === "failed") {
        setFlash(status.data.error || "Remediation failed. Run a new audit before retrying.");
        setPrBusy(null);
        return;
      }
      waiting = status.data.status === "queued" ? waiting + 1 : 0;
      setFlash(status.data.status === "queued"
        ? waiting > 60
          ? "Still waiting for the remediation worker. Check that the “GrePurpl Remediation Worker” workflow is running in GitHub Actions."
          : "Remediation queued. Waiting for a worker…"
        : "Preparing verified patch. Re-auditing changes before creating the Draft PR…");
    }
    setFlash("Remediation is taking longer than expected. It continues in the background; check this audit again shortly.");
    setPrBusy(null);
  }

  // Return from GitHub: complete the signed-in user's OAuth verification, then refresh installations.
  useEffect(() => {
    if (!ready || demo || githubReturn.current || params.get("gh_return") !== "1") return;
    githubReturn.current = true;
    const code = params.get("gh_code");
    const state = params.get("gh_state");
    const callbackError = params.get("gh_error");
    router.replace("/dashboard?v=github");
    void (async () => {
      if (callbackError) {
        setFlash("GitHub did not complete the installation callback. Check the GitHub App callback/setup URL and retry.");
        return;
      }
      // A setup callback has an installation ID but no user identity. Start OAuth;
      // the API will only save installations returned for this authenticated GitHub user.
      if (!code || !state) return connectGitHub("authorize");
      const result = await api<{ repositories: number; audit_id: string | null }>("/v1/github/complete", { method: "POST", body: JSON.stringify({ code, state }) });
      const detail = (result.data as { detail?: unknown } | null)?.detail;
      if (!result.ok || !result.data) return setFlash(typeof detail === "string" ? detail : "GitHub connection failed. Please retry.");
      await loadGitHub();
      if (result.data.audit_id) {
        router.replace("/dashboard?v=verify");
        await createDraftPr(result.data.audit_id, true);
      } else {
        setFlash(result.data.repositories ? `GitHub connected: ${result.data.repositories} repositories.` : "No repository yet. Install the GitHub App on your account, then sync.");
      }
    })();
    // One-shot, guarded by githubReturn.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ready, params]);

  async function startScan(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const url = String(form.get("url")).trim();
    const targetType = String(form.get("target_type") || "repository");
    const alsoDomain = form.get("also_domain") === "on";
    const domainUrl = String(form.get("domain_url") || "").trim();
    const domainAuthorized = form.get("domain_authorized") === "on";
    const every = Number(form.get("every"));
    if (targetType === "domain") {
      if (!domainAuthorized) return setFlash("Confirm that you own or are authorized to assess this domain.");
      const ok = await act("/v1/domain-audits", { method: "POST", body: JSON.stringify({ domain_url: url, authorization_confirmed: true }) }, "Domain assessment queued. It appears below as it runs.");
      if (ok) router.push("/dashboard?v=audits");
      return;
    }
    const engines = form.getAll("engine").map(String);
    if (!engines.length) return setFlash("Choose at least one check.");
    if (!GITHUB.test(url)) return setFlash("Paste a repository URL like https://github.com/owner/repo");
    const monitor = () => act("/v1/schedules", { method: "POST", body: JSON.stringify({ repository_url: url, interval_hours: every, engines }) }, "Scan started and monitoring is on.");
    if (alsoDomain) {
      if (!domainUrl) return setFlash("Enter the website domain to include in the combined assessment.");
      if (!domainAuthorized) return setFlash("Confirm that you own or are authorized to assess this domain.");
      const ok = await act("/v1/comprehensive-audits", { method: "POST", body: JSON.stringify({ repository_url: url, domain_url: domainUrl, authorization_confirmed: true, engines }) }, "Combined code and domain assessment queued.");
      if (ok && every) await monitor();
      if (ok) router.push("/dashboard?v=audits");
      return;
    }
    const ok = await act("/v1/audits", { method: "POST", body: JSON.stringify({ repository_url: url, engines }) }, "Scan queued. It appears below as it runs.");
    if (ok && every) await monitor();
    if (ok) router.push("/dashboard?v=audits");
  }

  async function scanRepository(fullName: string, engines: string[] = DEFAULT_REPOSITORY_ENGINES) {
    if (!engines.length) return setFlash("Choose at least one check.");
    if (await act("/v1/audits", { method: "POST", body: JSON.stringify({ repository_url: repoUrl(fullName), engines }) }, "Scan queued. It appears below as it runs.")) router.push("/dashboard?v=audits");
  }

  async function upload(file: File, engines: string[]) {
    if (!engines.length) return setFlash("Choose at least one check.");
    if (file.size > 50_000_000) return setFlash("This archive is over the 50 MB limit.");
    if ((await act(`/v1/audits/zip?name=${encodeURIComponent(file.name)}&engines=${engines.join(",")}`, { method: "POST", headers: { "Content-Type": "application/zip" }, body: file }, "Archive uploaded. The scan has started."))) router.push("/dashboard?v=audits");
  }

  async function signOut() {
    await safeSupabase()?.auth.signOut();
    router.push("/");
  }

  function exportReport() {
    if (!detail || !openAuditPdf(detail)) setFlash("Allow pop-ups to create your PDF report.");
  }

  function exportJsonReport() {
    if (!detail) return;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([JSON.stringify(detail, null, 2)], { type: "application/json" }));
    a.download = `grepurpl-${detail.report.repository.replace(/\W+/g, "-")}.json`;
    a.click();
  }

  const latest = detail && detail.id === openId ? detail : null;

  const scanForm = <ScanForm engines={ENGINES} onSubmit={startScan} onUpload={upload} repositories={github?.repositories ?? []} onPick={scanRepository} onConnect={github?.configured ? () => go("github") : undefined} />;

  const list = (rows: Audit[], allowRescan = false) => rows.length === 0 ? <p>No scan yet.</p> : (
    <ul className="rows">{rows.map((a) => {
      const rescanPending = audits.some((item) => item.repository === a.repository && PENDING(item));
      return (
        <li key={a.audit_id} className="line between">
          <button disabled={a.status !== "completed"} onClick={() => go("audit", a.audit_id)}>
            <span><b>{a.repository}</b><small>{a.source_kind} · {date(a.created_at)}{a.status === "failed" ? " · Scan could not be completed; retry available." : ""}</small></span><em className={`st ${a.status}`}>{a.status}</em>
          </button>
          {allowRescan && ["github", "domain"].includes(a.source_kind) && <button className="b ghost" disabled={rescanPending || demo} title={demo ? "Connect the API to rescan projects." : rescanPending ? "A scan is already running for this project." : "Run the same security checks again"} onClick={() => void act(a.source_kind === "domain" ? "/v1/domain-audits" : "/v1/audits", { method: "POST", body: JSON.stringify(a.source_kind === "domain" ? { domain_url: `https://${a.repository}`, authorization_confirmed: true } : { repository_url: repoUrl(a.repository), engines: ENGINES.map(([engine]) => engine) }) }, "Rescan queued. The new run will appear in Projects.")}>Re-scan</button>}
        </li>
      );
    })}</ul>
  );

  const openRow = (r: { auditId: string; title: string; evidence: { file_path: string; start_line: number | null } }) => { setFocus(`${r.auditId}|${r.title}|${r.evidence.file_path}${r.evidence.start_line ? `:${r.evidence.start_line}` : ""}`); setPalette(false); go("findings"); };
  const explorer = (rows: ReturnType<typeof rowsOf>) => <Explorer key={focus} rows={rows} initial={focus} copy={copy} verify={() => go("verify")} />;
  const search = <input aria-label="Search" placeholder="Search by repository, file or title" value={query} onChange={(e) => setQuery(e.target.value)} />;
  const copy = (text: string) => navigator.clipboard.writeText(text).then(() => setFlash("Copied."));

  const verify = (p: Detail) => {
    const repo = p.report.repository;
    const source = audits.find((a) => a.audit_id === p.id)?.source_kind ?? p.report.source_kind ?? "unknown";
    const isSupportedManifest = (path: string) => /^requirements[^/]*\.txt$/i.test(path.split("/").pop() ?? "");
    const fixes = [...new Map(p.findings.filter((f) => f.package && f.fixed_versions?.length && isSupportedManifest(f.evidence.file_path)).map((f) => [`${f.evidence.file_path}:${f.package}`, f])).values()];
    const unsupportedFixes = [...new Map(p.findings.filter((f) => f.package && f.fixed_versions?.length && !isSupportedManifest(f.evidence.file_path)).map((f) => [`${f.evidence.file_path}:${f.package}`, f])).values()];
    const canCreatePr = source === "github" && fixes.length > 0;
    const command = source === "domain" ? "" : `grepurpl-fix ${source.includes("zip") ? "--zip app.zip" : repoUrl(repo)} --patch-out fix.diff`;
    const done = p.diff?.previous_audit_id ? p.diff.resolved?.length ?? 0 : 0;
    return (
      <section key={p.id} className="panel">
        <div className="line between"><h2>{repo}</h2><em className={done ? "st completed" : ""}>{done ? `${done} resolved by rescan` : p.diff?.previous_audit_id ? "Rescanned: nothing resolved" : "Not verified yet"}</em></div>
        <ol className="story">
          <li className="on"><b>Detected</b><p>{p.findings.length} open finding(s).</p><button className="b ghost" onClick={() => go("audit", p.id)}>See the evidence</button></li>
          <li className={fixes.length ? "on" : ""}><b>Proposed fix</b>
            {fixes.length ? <><pre>{fixes.map((f) => `+ ${f.package} — fixed version available   # ${f.evidence.file_path}`).join("\n")}</pre><p>Automatic remediation currently supports exact pins in Python requirements*.txt files. To get a reviewable diff locally:</p><pre>{command}</pre><div className="line"><button className="b ghost" onClick={() => copy(command)}>Copy command</button>{canCreatePr && (prLinks[p.id] ? <a className="b" href={prLinks[p.id]} target="_blank" rel="noreferrer">Open draft PR</a> : <button className="b" disabled={prBusy === p.id || demo} onClick={() => void createDraftPr(p.id)}>{prBusy === p.id ? "Preparing verified patch…" : "Create draft PR"}</button>)}</div>{prFor === p.id && flash && <p role="status"><strong>{flash}</strong></p>}{canCreatePr && <small>GrePurpl re-audits the patched repository before opening a draft PR. Nothing is merged automatically.</small>}{unsupportedFixes.length > 0 && <p>{unsupportedFixes.length} other dependency finding(s) have a published fix, but their manifest or lockfile cannot yet be changed safely by GrePurpl.</p>}</>
              : source === "domain" ? <p>Domain-only findings require changes in the website or hosting configuration. Connect the corresponding source repository to enable code-level remediation.</p>
              : unsupportedFixes.length ? <p>{unsupportedFixes.length} dependency finding(s) have a published fix, but automatic remediation does not yet support their manifest or lockfile. No PR will be created for these findings.</p> : <p>No supported dependency upgrade to propose. Fix the code, or hand a finding to your coding agent.</p>}</li>
          <li><b>Verify</b><p>{prLinks[p.id] ? "Merge the draft PR on GitHub first, then verify: the scan reads your default branch." : "After merging your fix, run the same checks again."}</p>
            {source.includes("zip") ? <button className="b ghost" onClick={() => go("scan")}>Upload the fixed .zip</button>
              : source === "domain" ? <button className="b" onClick={() => act("/v1/domain-audits", { method: "POST", body: JSON.stringify({ domain_url: `https://${repo}`, authorization_confirmed: true }) }, "Domain rescan queued.")}>Rescan domain</button>
              : <button className="b" onClick={() => act("/v1/audits", { method: "POST", body: JSON.stringify({ repository_url: repoUrl(repo) }) }, "Verification scan queued.")}>{prLinks[p.id] ? "I merged it, verify" : "Verify"}</button>}</li>
          <li className={done ? "on" : ""}><b>Proof</b>{p.diff?.previous_audit_id ? <div className="delta"><span><strong>{done}</strong>resolved</span><span><strong>{p.diff.unchanged ?? 0}</strong>still there</span><span><strong>{p.diff.new?.length ?? 0}</strong>new</span></div> : <p>Appears after a second comparable scan.</p>}</li>
        </ol>
      </section>
    );
  };

  const views: Record<string, React.ReactNode> = {
    overview: audits.length === 0 ? (<>
      <section className="panel"><h2>Three steps to your first proof</h2><ol><li>Scan a repository.</li><li>Fix what matters first.</li><li>Scan again and compare.</li></ol></section>{scanForm}</>) : <Overview projects={projects} audits={audits} schedules={schedules} open={openRow} go={go} />,
    scan: scanForm,
    audits: <section className="panel"><h2>Projects and audits</h2><p>Open a completed scan to see its findings and coverage.</p><div className="line">{search}</div>{list(audits.filter((a) => a.repository.toLowerCase().includes(query.toLowerCase())), true)}</section>,
    findings: explorer(rowsOf(projects)),
    verify: projects.length ? <>{projects.map(verify)}</> : <section className="panel"><h2>Nothing to verify yet</h2><p>Scan a project first.</p><button className="b" onClick={() => go("scan")}>New scan</button></section>,
    audit: !latest ? <p>Loading…</p> : (<>
      <section className="panel">
        <div className="line between"><h2>{latest.report.repository}</h2><span className="line"><button className="b" onClick={exportReport}>Download PDF</button><button className="b ghost" onClick={exportJsonReport}>JSON</button></span></div>
        <p>{latest.report.score.score_status === "ready" ? "Score ready." : "Score withheld until every check has run and findings are confirmed."}</p>
        {latest.diff?.previous_audit_id && <p>Since the previous scan: {latest.diff.resolved?.length ?? 0} resolved, {latest.diff.new?.length ?? 0} new, {latest.diff.unchanged ?? 0} unchanged.</p>}
      </section>
      {explorer(rowsOf([latest]))}
      <section className="panel"><h2>Coverage</h2>
        <ul className="rows">{(latest.report.engines ?? []).map((e) => <li key={e.engine} className="line between"><span><b>{e.engine}</b></span><em className={e.status === "success" ? "st completed" : "st failed"}>{e.status === "success" ? "ran" : e.status.replace(/_/g, " ")}</em></li>)}</ul></section>
      <section className="panel"><h2>What this scan did not cover</h2><ul>{latest.report.limitations.map((l) => <li key={l}>{l}</li>)}</ul></section></>),
    monitoring: <section className="panel"><h2>Watched repositories</h2><p>Add one from New scan by choosing a daily or weekly rhythm.</p>
      <ul className="rows">{schedules.map((s) => <li key={s.id} className="line between"><span><b>{s.repository}</b><small>every {s.interval_hours} h · {s.enabled ? `next ${date(s.next_run_at)}` : "paused"}</small></span>
        <span className="line"><button className="b ghost" onClick={() => act(`/v1/schedules/${s.id}`, { method: "PATCH", body: JSON.stringify({ enabled: !s.enabled }) }, "Updated.")}>{s.enabled ? "Pause" : "Resume"}</button>
          <button className="b ghost" onClick={() => act(`/v1/schedules/${s.id}`, { method: "DELETE" }, "Removed.")}>Remove</button></span></li>)}</ul>
      <button className="b" onClick={() => go("scan")}>Add a repository</button></section>,
    inbox: <>
      <section className="panel"><h2>Ask the team</h2>
        <div className="chat">{messages.map((m) => <div key={m.id} className={m.sender === "user" ? "me" : ""}>{m.sender !== "user" && <img src={agentImg(m.sender)} alt={m.sender} />}<p>{m.body}</p></div>)}</div>
        <div className="line">{["what changed?", "status"].map((q) => <button key={q} className="b ghost" onClick={() => act("/v1/inbox", { method: "POST", body: JSON.stringify({ message: q }) }, "")}>{q}</button>)}</div>
        <form className="line" onSubmit={(e) => { e.preventDefault(); const el = e.currentTarget; const message = String(new FormData(el).get("m")).trim(); if (message) act("/v1/inbox", { method: "POST", body: JSON.stringify({ message }) }, "").then((ok) => ok && el.reset()); }}>
          <input name="m" aria-label="Message" placeholder="scan https://github.com/owner/repo every 12h" maxLength={2000} /><button className="b">Send</button></form>
      </section>
      <section className="panel"><h2>Agent team</h2><p>Security roles and capabilities</p><div className="two">{agents.map((a) => <section key={a.key} className="panel agent"><img src={agentImg(a.key)} alt="" /><h2>{a.team}</h2><p>{a.role}. {a.tagline}</p>
        {a.can_do_now.length > 0 && <><b>Today</b><ul>{a.can_do_now.map((x) => <li key={x}>{x}</li>)}</ul></>}{a.coming.length > 0 && <><b>Coming</b><ul>{a.coming.map((x) => <li key={x}>{x}</li>)}</ul></>}</section>)}</div></section>
    </>,
    integrations: <>
      <section className="panel"><h2>Your coding agent (MCP)</h2><p>Runs on your machine. Install the project, then add the server.</p><pre>claude mcp add grepurpl -- grepurpl-mcp</pre><Link href="/docs">Full setup guide</Link></section>
      <section className="panel"><h2>Pull request check (GitHub Actions)</h2><pre>{"jobs:\n  grepurpl:\n    uses: christopherdikesa/grepurpl/.github/workflows/grepurpl-security.yml@main"}</pre></section></>,
    settings: <>
      <section className="panel"><h2>Account</h2><p>{email}</p><button className="b ghost" onClick={signOut}>Sign out</button></section>
      <section className="panel"><h2>Appearance</h2><div className="line">{["dark", "light"].map((t) => <button key={t} className={theme === t ? "b" : "b ghost"} onClick={() => pref("theme", t)}>{t === "dark" ? "Dark" : "Light"}</button>)}</div></section>
      <section className="panel"><h2>Sidebar</h2><div className="line">{[["open", "Expanded"], ["rail", "Collapsed"], ["hover", "Expand on hover"]].map(([v, l]) => <button key={v} className={side === v ? "b" : "b ghost"} onClick={() => pref("side", v)}>{l}</button>)}</div></section>
      <section className="panel"><h2>Plan</h2><p>Billing is not live during the preview.</p><Link href="/pricing">See plans</Link></section></>,
  };
  const downloadJson = (filename: string, value: unknown) => {
    const blob = new Blob([JSON.stringify(value, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    anchor.click();
    URL.revokeObjectURL(url);
  };
  const allRows = rowsOf(projects);
  const completed = audits.filter((a) => a.status === "completed");
  const timeline = [...audits].sort((a, b) => b.created_at.localeCompare(a.created_at));
  const severityCount = (level: string) => allRows.filter((f) => f.severity.toLowerCase() === level).length;
  const eventRows = [
    ...audits.map((a) => ({
      id: `scan:${a.audit_id}`, at: a.created_at,
      kind: a.status === "failed" ? "scan_failed" : a.status === "completed" ? "scan_completed" : "scan_running",
      title: a.repository,
      detail: a.status === "failed" ? "The scan could not be completed. Review the scan and retry." : a.status === "completed" ? "Security assessment completed." : "Security assessment is still running.",
      state: a.status === "failed" ? "Failed" : a.status === "completed" ? "Completed" : "In progress",
      category: "Scan",
    })),
    ...projects.flatMap((p) => (p.report.engines ?? []).flatMap((engine) => {
      const status = String(engine.status ?? "").toLowerCase();
      if (!["failed", "error", "skipped", "not_run", "unavailable", "timeout"].includes(status)) return [];
      const failed = ["failed", "error", "timeout"].includes(status);
      return [{
        id: `engine:${p.id}:${engine.engine}`, at: audits.find((a) => a.audit_id === p.id)?.created_at ?? "",
        kind: failed ? "check_failed" : "check_skipped", title: String(engine.engine).toUpperCase(),
        detail: failed ? "This security check did not finish successfully. Other checks may still have completed." : "This security check was not run. The scan report records incomplete coverage.",
        state: failed ? "Failed" : "Skipped", category: "Check",
      }];
    })),
    ...projects.flatMap((p) => {
      const skipped = Number(p.report.coverage?.skipped_checks ?? 0);
      const failed = Number(p.report.coverage?.failed_checks ?? 0);
      const at = audits.find((a) => a.audit_id === p.id)?.created_at ?? "";
      return [
        ...(skipped > 0 ? [{ id: `coverage-skipped:${p.id}`, at, kind: "checks_skipped", title: p.report.repository, detail: `${skipped} security check(s) were skipped. Coverage is incomplete.`, state: "Skipped", category: "Coverage" }] : []),
        ...(failed > 0 ? [{ id: `coverage-failed:${p.id}`, at, kind: "checks_failed", title: p.report.repository, detail: `${failed} security check(s) failed to complete. Review coverage before relying on this report.`, state: "Failed", category: "Coverage" }] : []),
      ];
    }),
    ...allRows.map((f) => ({
      id: `finding:${f.auditId}:${f.title}`,
      at: audits.find((a) => a.audit_id === f.auditId)?.created_at ?? "",
      kind: "finding_detected", title: f.title,
      detail: `${f.severity} · ${f.repo} · ${f.evidence.file_path}`,
      state: "Open", category: "Finding",
    })),
  ].sort((a, b) => b.at.localeCompare(a.at));
  const exportAudit = async (id: string) => {
    const [report, findings, diff] = await Promise.all([
      api<Report>(`/v1/audits/${id}`), api<{ findings: Finding[] }>(`/v1/audits/${id}/findings`), api<Diff>(`/v1/audits/${id}/diff`)
    ]);
    if (!report.ok || !report.data || !findings.ok || !findings.data) { setFlash("Evidence export failed. The audit data could not be loaded."); return; }
    downloadJson(`grepurpl-evidence-${id}.json`, { schema: "grepurpl.evidence.v1", exported_at: new Date().toISOString(), report: report.data, findings: findings.data.findings, comparison: diff.data });
  };

  const exportPdfAudit = async (id: string) => {
    const popup = window.open("", "_blank");
    if (!popup) { setFlash("Allow pop-ups to create your PDF report."); return; }
    popup.document.write("<p style='font:14px Arial;padding:24px'>Preparing your GrePurpl report…</p>");
    const [report, findings, diff] = await Promise.all([
      api<Report>(`/v1/audits/${id}`), api<{ findings: Finding[] }>(`/v1/audits/${id}/findings`), api<Diff>(`/v1/audits/${id}/diff`)
    ]);
    if (!report.ok || !report.data || !findings.ok || !findings.data) {
      popup.close();
      setFlash("PDF export failed. The audit data could not be loaded.");
      return;
    }
    openAuditPdf({ id, report: report.data, findings: findings.data.findings, diff: diff.data ?? null }, popup);
  };
  views["agent-activity"] = <section className="panel"><h2>Agent activity</h2><p>Live activity recorded by the four deterministic GrePurpl agents.</p>{messages.length ? <ul className="rows">{messages.filter((m) => m.sender !== "user").map((m) => <li key={m.id} className="line"><span><b>{m.sender.toUpperCase()} TEAM</b><small>{m.body}</small></span></li>)}</ul> : <p>No agent activity has been recorded. Start a conversation in Ask the team.</p>}<button className="b ghost" onClick={() => go("inbox")}>Open agent inbox</button></section>;
  views.tasks = <section className="panel"><h2>Security work queue</h2><p>Actionable work derived from your latest completed audits. Each item links to its underlying evidence; no synthetic tasks are created.</p>{allRows.length ? <ul className="rows">{allRows.map((f) => <li key={`${f.auditId}:${f.title}`}><button onClick={() => go("audit", f.auditId)}><span><b>{f.title}</b><small>{f.repo} · {f.evidence.file_path}</small></span><em className={`st ${f.severity.toLowerCase()}`}>{f.severity}</em></button></li>)}</ul> : <p>No findings are waiting for action.</p>}</section>;
  views.approvals = <section className="panel"><h2>Fix review queue</h2><p>Dependency upgrades are suggestions, not applied changes. Review the package, target version and evidence before running the fixer.</p>{allRows.filter((f) => f.package && f.fixed_versions?.length).length ? <ul className="rows">{allRows.filter((f) => f.package && f.fixed_versions?.length).map((f) => <li key={`${f.auditId}:${f.title}`}><span><b>{f.package} → {f.fixed_versions?.[0]}</b><small>{f.title} · {f.repo} · {f.evidence.file_path}</small></span><button className="b ghost" onClick={() => { go("verify", f.auditId); }}>Review</button></li>)}</ul> : <p>No supported dependency upgrade proposals are available in the latest findings.</p>}</section>;
  views.alerts = <section className="panel"><h2>Alerts</h2><p>Browser alerts are delivered on this device when scan status changes. Slack, WhatsApp and webhook delivery require server-side provider credentials and are not represented as connected.</p><p>{alertConfigured ? `Configured events: ${alertEvents.join(", ")} · destination: ${alertChannel}` : "No alert preferences configured."}</p><button className="b" onClick={() => setAlertModal(true)}>Configure alerts</button></section>;
  views["security-events"] = <SecurityEventsView projects={projects} audits={audits} loading={!dataLoaded} error={dashboardError} onOpenAudit={(id) => go("audit", id)} />;
  views["scan-history"] = <section className="panel"><h2>Scan history</h2><p>Every scan submitted to this workspace, including failed and in-progress jobs.</p>{list(timeline)}</section>;
  views["security-reports"] = <section className="panel"><h2>Security reports</h2><p>Download the canonical report and normalized findings for any completed audit.</p>{completed.length ? <ul className="rows">{completed.map((a) => <li key={a.audit_id}><span><b>{a.repository}</b><small>{date(a.created_at)} · {a.audit_id}</small></span><span className="line"><button className="b ghost" onClick={() => void exportPdfAudit(a.audit_id)}>PDF</button><button className="b ghost" onClick={() => void exportAudit(a.audit_id)}>JSON</button></span></li>)}</ul> : <p>Reports appear after an audit completes.</p>}</section>;
  views["risk-trends"] = <section className="panel"><h2>Risk trends</h2><p>Finding severity across completed scans currently loaded for this workspace. This is a scan-level snapshot, not a prediction.</p>{SEV.map((s) => <div key={s} className="line between"><span>{s}</span><span>{severityCount(s)}</span></div>)}<p>{completed.length} completed scans · {allRows.length} findings in the latest project snapshots.</p></section>;
  views["remediation-performance"] = <section className="panel"><h2>Remediation performance</h2><p>Measured only from comparable before/after audit records. No estimated savings or simulated success rates.</p>{projects.length ? <ul className="rows">{projects.map((p) => <li key={p.id}><span><b>{p.report.repository}</b><small>{p.diff?.previous_audit_id ? `${p.diff.resolved?.length ?? 0} resolved · ${p.diff.unchanged ?? 0} unchanged · ${p.diff.new?.length ?? 0} new` : "Baseline only — rescan to measure remediation"}</small></span><button className="b ghost" onClick={() => go("audit", p.id)}>Evidence</button></li>)}</ul> : <p>Complete at least one audit to establish a baseline.</p>}</section>;
  views.evidence = <section className="panel"><h2>Exportable evidence</h2><p>Export the stored report, findings and before/after comparison for an individual audit.</p>{completed.length ? <ul className="rows">{completed.map((a) => <li key={a.audit_id}><span><b>{a.repository}</b><small>{a.audit_id} · {date(a.created_at)}</small></span><button className="b ghost" onClick={() => void exportAudit(a.audit_id)}>Download evidence</button></li>)}</ul> : <p>No completed audit evidence is available yet.</p>}</section>;
  views["team-access"] = <section className="panel"><h2>Team and access</h2><p>Current authenticated identity and session controls.</p><p><b>{email || "Authenticated user"}</b></p><p>Multi-member invitations and role-based workspace membership are not enabled by the current identity schema. This page will not claim to manage seats it cannot enforce.</p><button className="b ghost" onClick={signOut}>Sign out</button></section>;
  views.billing = <section className="panel"><h2>Billing and plan</h2><p>Billing is not connected to a payment provider in this deployment. No subscription, invoice or payment status is fabricated.</p><Link className="b" href="/pricing">View available plans</Link></section>;
  views.github = <>
    <section className="panel"><h2>GitHub</h2><p>Install the GrePurpl GitHub App to authorize repository access. GitHub sends you back here; GrePurpl then synchronizes the repositories available to that installation.</p>
      {github && !github.configured ? <p role="status">GitHub App connection is not configured on this server. Set the GitHub App and OAuth credentials in the API environment.</p> : <>
        <div className="line">
          {github?.installed
            ? <button className="b ghost" disabled={demo} onClick={() => {
                const url = github.uninstall_url || "https://github.com/settings/installations";
                window.open(url, "_blank", "noopener,noreferrer");
                setFlash("GitHub installation settings opened. Uninstall GrePurpl there, then return here; the connection status refreshes automatically.");
              }}>Uninstall GitHub App</button>
            : <button className="b" disabled={demo} onClick={() => void connectGitHub("install")}>Install GitHub App</button>}
          <button className="b ghost" disabled={demo || !github?.configured} onClick={() => void connectGitHub("authorize")}>Sync / detect existing installation</button>
          <button className="b ghost" disabled={demo} onClick={() => void loadGitHub()}>Refresh status</button>
        </div>
        <p role="status">{github?.installed
          ? `GitHub App installed · ${github.installation_count} installation(s) · ${github.repositories.length} accessible repositories.`
          : "GrePurpl has not linked a GitHub installation to this account yet. Install the App, or use “Sync / detect existing installation” if you already installed it."}</p>
        {github?.repositories.length ? <ul className="rows">{github.repositories.slice(0, 8).map((r) => <li key={r.full_name} className="line between"><span><b>{r.full_name}</b><small>{r.private ? "private" : "public"}{r.can_push ? "" : " · read only"}</small></span><button className="b ghost" onClick={() => void scanRepository(r.full_name)}>Scan</button></li>)}</ul> : null}
      </>}
      <small>For organization installations, an organization owner may need to manage or remove the App from the organization’s GitHub settings.</small>
      <Link href="/docs">GitHub setup guide</Link>
    </section>
  </>;
  views["github-actions"] = <>
    <section className="panel"><h2>GitHub Actions</h2><p>Recent pull requests and CI workflow runs for connected repositories. This view refreshes every 15 seconds while open.</p>
      {github?.repositories.length ? <>
        <label className="repo-activity-select">Repository
          <select value={githubActivityRepo} onChange={(event) => { setGithubActivityRepo(event.target.value); setGithubActivity(null); }}>
            {github.repositories.map((repository) => <option key={repository.full_name} value={repository.full_name}>{repository.full_name}</option>)}
          </select>
        </label>
        <div className="line">
          <a className="b ghost" href={`https://github.com/${githubActivityRepo}/pulls`} target="_blank" rel="noreferrer">Open pull requests</a>
          <a className="b ghost" href={`https://github.com/${githubActivityRepo}/actions`} target="_blank" rel="noreferrer">Open GitHub Actions</a>
        </div>
        {githubActivityLoading && !githubActivity ? <p>Loading GitHub activity…</p> : null}
        {githubActivity && <>
          <h3>Pull requests</h3>
          {githubActivity.pull_requests.length ? <ul className="rows">{githubActivity.pull_requests.map((pr) => <li key={pr.number} className="line between">
            <span><b>#{pr.number} · {pr.title}</b><small>{pr.merged ? "Merged" : pr.draft ? "Draft" : pr.state} · updated {date(pr.updated_at)}</small></span>
            <a href={pr.url} target="_blank" rel="noreferrer">Open PR</a>
          </li>)}</ul> : <p>No pull requests found.</p>}
          <h3>CI / workflow runs</h3>
          {!githubActivity.ci_available ? <p role="status">{githubActivity.ci_message || "CI status is not available for this installation."}</p>
            : githubActivity.workflow_runs.length ? <ul className="rows">{githubActivity.workflow_runs.map((run) => <li key={run.id} className="line between">
              <span><b>{run.display_title || run.name}</b><small>{run.name} · {run.event} · {run.head_branch} · {date(run.updated_at)}</small></span>
              <span className={`st ${run.conclusion === "success" ? "completed" : run.conclusion === "failure" ? "failed" : ""}`}>{run.status === "completed" ? run.conclusion || "completed" : run.status}</span>
              <a href={run.url} target="_blank" rel="noreferrer">Logs</a>
            </li>)}</ul> : <p>No workflow runs found.</p>}
        </>}
      </> : <p>Install GitHub App and sync repositories to see pull requests and CI activity.</p>}
      <p>For live CI status, the GrePurpl GitHub App needs the <b>Actions: read</b> permission. Updates are polled every 15 seconds; this is not a server-sent event stream.</p>
      <Link href="/docs">Workflow setup guide</Link>
    </section>
    <section className="panel"><h2>GrePurpl security workflow</h2><p>Run GrePurpl security checks in your pull request workflow.</p><pre>{"jobs:\n  grepurpl:\n    uses: christopherdikesa/grepurpl/.github/workflows/grepurpl-security.yml@main"}</pre></section>
  </>;
  views.mcp = <section className="panel"><h2>MCP</h2><p>Connect your local coding agent to GrePurpl.</p><pre>claude mcp add grepurpl -- grepurpl-mcp</pre><Link href="/docs">MCP setup guide</Link></section>;
  views.repositories = <section className="panel"><h2>Scanned repositories</h2><p>All repositories currently accessible to the installed GrePurpl GitHub App. Repositories without a previous audit are included too.</p>
    {!github?.installed ? <><p>Install the GitHub App and sync repositories to populate this list.</p><button className="b" onClick={() => go("github")}>Connect GitHub</button></>
      : github.repositories.length ? <ul className="rows">{github.repositories.filter((repository) => repository.full_name.toLowerCase().includes(query.toLowerCase())).map((repository) => {
        const latestAudit = [...audits].filter((audit) => audit.repository.toLowerCase() === repository.full_name.toLowerCase()).sort((a, b) => b.created_at.localeCompare(a.created_at))[0];
        return <li key={repository.full_name} className="line between">
          <span><b>{repository.full_name}</b><small>{repository.private ? "Private" : "Public"} · {repository.can_push ? "write access" : "read only"} · {latestAudit ? `last scan ${date(latestAudit.created_at)} · ${latestAudit.status}` : "not scanned yet"}</small></span>
          <span className="line"><button className="b ghost" onClick={() => { setGithubActivityRepo(repository.full_name); go("github-actions"); }}>Activity</button><button className="b" disabled={!repository.can_push} onClick={() => void scanRepository(repository.full_name)}>Scan</button></span>
        </li>;
      })}</ul> : <p>No repositories are accessible. Check the repositories selected in GitHub App settings, then sync again.</p>}
    <div className="line"><input aria-label="Filter repositories" placeholder="Filter repositories…" value={query} onChange={(event) => setQuery(event.target.value)} /><button className="b ghost" disabled={!github?.installed} onClick={() => void connectGitHub("authorize")}>Sync repositories</button></div>
  </section>;
  const current = view === "audit" ? "audits" : view;

  return (
    <div className="dash" data-theme={theme} data-side={side}>
      {drawer && <button className="veil" aria-label="Close menu" onClick={() => setDrawer(false)} />}
      <aside data-drawer={drawer || undefined}>
        <Link href="/" className="brand"><img src="/landing/icon.png" alt="" /><span>grepurpl</span></Link>
        <div className="full"><BranchedMenu items={MENU} defaultOpen={Math.max(0, MENU.findIndex((group) => group.children.some((item) => item.value === current)))} defaultActive={current} onSelect={(v: string) => go(v)} color="var(--ink)" accentColor="var(--accent)" lineColor="var(--line)" width={228} indent={34} /></div>
        <nav className="mini" aria-label="Dashboard groups">{MENU.map((group, i) => <button key={group.label} title={group.label} aria-label={group.label} aria-expanded={compactGroup === i} aria-current={group.children.some((p) => p.value === current)} onClick={() => setCompactGroup(compactGroup === i ? null : i)}>{icon(group.icon)}</button>)}</nav>
        {side !== "open" && compactGroup !== null && <div className="mini-popover" role="menu" aria-label={MENU[compactGroup].label}>
          <div className="mini-popover__title">{MENU[compactGroup].label}<button aria-label="Close group" onClick={() => setCompactGroup(null)}>×</button></div>
          {MENU[compactGroup].children.map((p) => <button key={p.value} role="menuitem" aria-current={p.value === current} onClick={() => go(p.value)}>{p.icon}<span>{p.label}</span></button>)}
        </div>}
        <div className="sidebar-art" aria-hidden="true"><GradientASCII colors={["#a855f7","#f6f8ff","#c6a7e4","#755493"]} shape="horizon" characters=" =+xX0S8#@" cellSize={14} density={0.86} glyphOpacity={0.85} glow={0.2} depthOfField={0.22} flicker={0.2} softness={0.5} scale={1} flow={0.5} speed={1} gradientOpacity={0.65} grain={0.08} variation={0} mouseInteraction scrambleRadius={0.1} clickEffect="wave" intro lightMode /></div>
        <button className="mode" onClick={() => { setCompactGroup(null); pref("side", side === "open" ? "rail" : side === "rail" ? "hover" : "open"); }} title="Change sidebar mode"><PanelLeft size={16} /><span>{side === "open" ? "Expanded" : side === "rail" ? "Collapsed" : "On hover"}</span></button>
      </aside>
      {palette && <Palette close={closePalette} items={[
        ...PAGES.map((p) => ({ label: p.label, hint: "Page", run: () => { setPalette(false); go(p.value); } })),
        ...projects.map((p) => ({ label: p.report.repository, hint: "Project", run: () => { setPalette(false); go("audit", p.id); } })),
        ...rowsOf(projects).map((r) => ({ label: r.title, hint: r.repo, run: () => openRow(r) })),
      ]} />}
      {alertModal && <div className="alert-backdrop" role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget) setAlertModal(false); }}>
        <section className="alert-modal" role="dialog" aria-modal="true" aria-labelledby="alert-title">
          <button className="alert-close" aria-label="Close" onClick={() => setAlertModal(false)}>×</button>
          <h2 id="alert-title">Notification preferences</h2><p>Choose which scan events should trigger an alert and where you want to receive it.</p>
          <fieldset><legend>Notify me when</legend>
            {[[ "scan_completed", "A scan is completed" ], [ "vulnerability_found", "A vulnerability is found" ], [ "scan_failed", "A scan fails" ]].map(([value, label]) => <label key={value}><input type="checkbox" checked={alertEvents.includes(value)} onChange={(e) => setAlertEvents((old) => e.target.checked ? [...old, value] : old.filter((x) => x !== value))} />{label}</label>)}
          </fieldset>
          <fieldset className="channels"><legend>Destination</legend>
            {([["browser", "Browser", <Globe key="i" size={20} />], ["slack", "Slack", <img key="i" src="/brands/slack.svg" alt="" />], ["whatsapp", "WhatsApp", <img key="i" src="/brands/whatsapp.svg" alt="" />], ["webhook", "Webhook", <Webhook key="i" size={20} />]] as const).map(([value, label, mark]) => <label key={value}><input type="radio" name="alert-channel" value={value} checked={alertChannel === value} onChange={() => setAlertChannel(value)} />{mark}<span>{label}</span></label>)}
          </fieldset>
          {alertChannel !== "browser" && <label className="alert-field">{alertChannel === "slack" ? "Slack webhook URL" : alertChannel === "whatsapp" ? "WhatsApp number or provider endpoint" : "Webhook URL"}<input value={alertDestination} onChange={(e) => setAlertDestination(e.target.value)} placeholder={alertChannel === "whatsapp" ? "+243…" : "https://…"} /></label>}
          <p className="alert-note">{alertChannel === "browser" ? "Browser notifications use this device. Permission will be requested when browser delivery is connected." : "External delivery is not connected to the backend yet. These destination details are saved locally only; no Slack, WhatsApp or webhook message will be sent yet."}</p>
          <div className="line"><button className="b" disabled={!alertEvents.length || (alertChannel !== "browser" && !alertDestination.trim())} onClick={saveAlerts}>Save preferences</button><button className="b ghost" onClick={() => setAlertModal(false)}>Cancel</button></div>
        </section>
      </div>}
      <main>
        <header>
          {demo && <span className="sample">Sample data</span>}
          <button className="icon burger" aria-label="Menu" onClick={() => setDrawer(true)}><Menu size={18} /></button>
          <h1>{PAGES.find((p) => p.value === current)?.label ?? "Overview"}</h1>
          <button className="find" onClick={() => setPalette(true)}>Search<kbd>⌘K</kbd></button>
          <button className={`icon bell-toggle ${alertConfigured ? "is-configured" : ""}`} aria-label="Configure notifications" title={alertConfigured ? "Notification preferences configured" : "Configure notifications"} onClick={() => setAlertModal(true)}><Bell size={18} /><span>{alertConfigured ? "On" : "Set up"}</span></button>
          <button className="icon" aria-label="Switch theme" onClick={() => pref("theme", theme === "dark" ? "light" : "dark")}>{theme === "dark" ? <Sun size={18} /> : <Moon size={18} />}</button>
          <Link className="doc" href="/docs"><BookOpen size={15} /><span>Documentation</span></Link>
          <button className="b" onClick={() => go("scan")}>New scan</button>
          <details className="account" onBlur={(e) => { if (!e.currentTarget.contains(e.relatedTarget)) e.currentTarget.open = false; }} onKeyDown={(e) => { if (e.key === "Escape") e.currentTarget.open = false; }}>
            <summary aria-label="Account menu">{(email[0] ?? "?").toUpperCase()}</summary>
            <div>
              <p><small>Signed in as</small><b>{email}</b></p>
              <button onClick={(e) => { e.currentTarget.closest("details")!.open = false; go("settings"); }}>Settings</button>
              <Link href="/docs">Documentation</Link>
              <Link href="/pricing">Plans</Link>
              <button onClick={signOut}>Sign out</button>
            </div>
          </details>
        </header>
        <div className="content">
          {flash && <p className="flash" role="status">{flash}</p>}
          {dashboardError && <div className="dashboard-error" role="alert">
            <span>{dashboardError}</span>
            <button className="b ghost" disabled={refreshing} onClick={() => {
              if (dashboardError.toLowerCase().includes("session")) { router.push("/login"); return; }
              if (!safeSupabase()) { window.location.reload(); return; }
              setDashboardError("");
              setDataLoaded(false);
              void refresh();
            }}>
              {refreshing ? "Retrying…" : "Retry"}
            </button>
          </div>}
          {!ready || !dataLoaded ? <DashboardSkeleton /> : <>
            {pending && <ScanArena scans={audits.filter(PENDING)} />}
            {views[view] ?? views.overview}
          </>}
        </div>
      </main>
    </div>
  );
}

export default function Page() {
  return <Suspense><Dashboard /></Suspense>;
}
