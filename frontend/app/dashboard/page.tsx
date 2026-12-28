/* eslint-disable @next/next/no-img-element */
"use client";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useState } from "react";
import { Activity, Bug, ShieldCheck, FolderGit2, Home, Menu, MessagesSquare, Moon, PanelLeft, Plug, Settings, Sun, BookOpen, Bot, GitBranch, FileText, TrendingUp, Download, Bell, History, Users, CreditCard, ClipboardCheck, ListTodo, Radio, Workflow, Globe, Webhook } from "lucide-react";
import BranchedMenu from "../../landing/rb/BranchedMenu";
import { agentImg } from "@/lib/agents";
import { api } from "@/lib/api";
import { supabase } from "@/lib/supabase";
import { SAMPLE, type Agent, type Audit, type Detail, type Diff, type Finding, type Message, type Report, type Schedule } from "./data";
import { Explorer, Overview, Palette, rowsOf, SEV } from "./pro";
import { clearScan, loadScan } from "@/lib/publicScan";
import ScanArena from "./ScanArena";
import ScanForm from "./ScanForm";
import GradientASCII from "../../landing/rb/GradientASCII";
import "@fontsource-variable/geist";
import "@fontsource-variable/geist-mono";
import "./dashboard.css";
import "./pro.css";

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
const ENGINES = [["semgrep", "Semgrep", "SAST · code patterns"], ["trivy", "Trivy", "SCA · vulnerable dependencies"], ["osv", "OSV-Scanner", "SCA · offline dependency advisories"], ["gitleaks", "Gitleaks", "Secrets · exposed secrets"], ["hardening", "Hardening", "Infra · CI/CD and configuration"], ["checkov", "Checkov", "IaC · policy checks"], ["zizmor", "Zizmor", "CI · GitHub Actions security"]];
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


const pdfEscape = (value: unknown) => String(value ?? "").replace(/[&<>"']/g, (char) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
}[char] ?? char));

function openAuditPdf(detail: Detail, existingPopup?: Window): boolean {
  const report = detail.report;
  const findings = detail.findings ?? [];
  const excluded = report.non_scored_findings ?? [];
  const scored = findings.filter((finding) => !excluded.some((item) => item.finding_id && item.finding_id === finding.finding_id));
  const levels = ["critical", "high", "medium", "low", "info", "unknown"];
  const counts = Object.fromEntries(levels.map((level) => [level, scored.filter((f) => f.severity.toLowerCase() === level).length]));
  const maxCount = Math.max(1, ...Object.values(counts));
  const colors: Record<string, string> = { critical: "#991b1b", high: "#dc2626", medium: "#d97706", low: "#2563eb", info: "#64748b", unknown: "#94a3b8" };
  const chart = levels.filter((level) => counts[level] > 0).map((level) =>
    '<div class="bar-row"><span>' + pdfEscape(level.toUpperCase()) + '</span><div class="bar-track"><i style="width:' +
    Math.max(2, Math.round((counts[level] / maxCount) * 100)) + '%;background:' + colors[level] +
    '"></i></div><b>' + counts[level] + '</b></div>'
  ).join("") || '<p class="muted">No findings were recorded in this audit.</p>';
  const coverage = report.coverage;
  const coveragePercent = coverage?.applicable_checks ? Math.round(coverage.executed_checks / coverage.applicable_checks * 100) : null;
  const engines = report.engines ?? [];
  const skippedEngineChecks = Math.max(0, 7 - engines.length) +
    engines.filter((engine) => engine.status === "unavailable" || engine.status === "timeout").length;
  const skippedNonEngineChecks = Math.max(0, (coverage?.skipped_checks ?? 0) - skippedEngineChecks);
  const engineRows = engines.map((engine) =>
    '<tr><td>' + pdfEscape(engine.engine) + '</td><td>' + pdfEscape(engine.status.replace(/_/g, " ")) +
    '</td><td>' + pdfEscape(engine.version ?? "—") + '</td><td>' + pdfEscape(engine.error ?? "—") + '</td></tr>'
  ).join("");
  const inventory = report.inventory;
  const technologies = inventory?.technologies ?? [];
  const technologyNames = [...new Set(technologies.map((item) => item.name))];
  const taintFlows = inventory?.taint_flows ?? [];
  const renderFinding = (finding: Finding, index: number, excluded = false) => {
    const evidence = finding.evidence;
    const location = evidence.file_path
      ? evidence.file_path + (evidence.start_line ? ':' + evidence.start_line + (evidence.end_line && evidence.end_line !== evidence.start_line ? '-' + evidence.end_line : '') : '')
      : "File location not provided";
    const fix = finding.fixed_versions?.length
      ? '<p><b>Available upgrade:</b> ' + pdfEscape(finding.package ?? "Dependency") + ' → ' + pdfEscape(finding.fixed_versions.join(", ")) + '</p>'
      : '<p><b>Next step:</b> Inspect the evidence, understand the code path or configuration involved, apply a targeted fix, then run the audit again.</p>';
    return '<article class="finding"><div class="finding-head"><span class="pill ' + pdfEscape(finding.severity.toLowerCase()) + '">' +
      pdfEscape(finding.severity.toUpperCase()) + '</span><span class="muted">' + (excluded ? "Not included in score" : "Finding " + (index + 1)) +
      '</span></div><h3>' + pdfEscape(finding.title) + '</h3><p>' +
      pdfEscape(finding.description || "The scanner reported this signal but did not provide a longer explanation.") +
      '</p><dl><div><dt>Where</dt><dd><code>' + pdfEscape(location) + '</code></dd></div><div><dt>Detected by</dt><dd>' +
      pdfEscape(evidence.source) + '</dd></div>' + (evidence.rule_id ? '<div><dt>Check</dt><dd><code>' + pdfEscape(evidence.rule_id) + '</code></dd></div>' : '') +
      (finding.status ? '<div><dt>Evidence status</dt><dd>' + pdfEscape(finding.status.replace(/_/g, " ")) + '</dd></div>' : '') +
      (finding.cwe_ids?.length ? '<div><dt>Weakness</dt><dd>' + pdfEscape(finding.cwe_ids.join(", ")) + '</dd></div>' : '') +
      (finding.cvss_vector ? '<div><dt>CVSS vector</dt><dd><code>' + pdfEscape(finding.cvss_vector) + '</code></dd></div>' : '') +
      '</dl>' + fix + '</article>';
  };
  const scoreText = report.score.score_status === "ready" && typeof report.score.score === "number" ? report.score.score + "/100" : "Not scored";
  const diff = detail.diff;
  const html = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>GrePurpl security audit</title><style>' +
  '@page{size:A4;margin:16mm 15mm 18mm}*{box-sizing:border-box}body{font:10pt/1.5 Arial,sans-serif;color:#172033}h1{font-size:25pt;margin:8px 0}h2{font-size:16pt;margin:0 0 10px}h3{font-size:12pt;margin:8px 0 5px}p{margin:5px 0 9px}.cover{padding:22px 0 18px;border-bottom:3px solid #7c3aed;margin-bottom:22px}.brand{font-weight:bold;color:#6d28d9;letter-spacing:2px}.sub,.muted{color:#64748b;font-size:8.5pt}.meta{display:flex;gap:18px;flex-wrap:wrap;margin-top:16px}.meta b{display:block;font-size:8pt;color:#64748b;text-transform:uppercase}.meta span{font-size:9pt;overflow-wrap:anywhere}.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin:14px 0}.card{border:1px solid #e2e8f0;border-radius:8px;padding:11px}.card b{font-size:19pt;display:block}.card span{font-size:8pt;color:#64748b}.section{margin:22px 0;break-inside:avoid}.grid{display:grid;grid-template-columns:1fr 1fr;gap:18px}.bar-row{display:grid;grid-template-columns:78px 1fr 24px;gap:8px;align-items:center;margin:7px 0;font-size:8pt}.bar-track{height:9px;background:#f1f5f9;border-radius:9px;overflow:hidden}.bar-track i{display:block;height:100%}table{width:100%;border-collapse:collapse;font-size:8.5pt}th,td{text-align:left;padding:7px;border-bottom:1px solid #e2e8f0;vertical-align:top}th{background:#f8fafc}.finding{border:1px solid #e2e8f0;border-radius:8px;padding:12px;margin:10px 0;break-inside:avoid}.finding-head{display:flex;justify-content:space-between}.pill{font-size:8pt;font-weight:bold;padding:3px 8px;border-radius:12px;background:#e2e8f0}.pill.critical,.pill.high{background:#fee2e2;color:#991b1b}.pill.medium{background:#fef3c7;color:#92400e}.pill.low{background:#dbeafe;color:#1d4ed8}.finding dl{margin:10px 0;display:grid;grid-template-columns:1fr 1fr;gap:7px}.finding dt{font-size:7.5pt;text-transform:uppercase;color:#64748b}.finding dd{margin:1px 0;overflow-wrap:anywhere}code{font-family:Consolas,monospace;font-size:8.5pt;overflow-wrap:anywhere}.notice{padding:10px 12px;background:#f8fafc;border-left:3px solid #7c3aed}.limitations li{margin:5px 0}.footer{border-top:1px solid #e2e8f0;padding-top:8px;margin-top:25px;color:#64748b;font-size:8pt}.break{break-before:page}@media print{.section,.finding{break-inside:avoid}.break{break-before:page}}</style></head><body>' +
  '<header class="cover"><div class="brand">GREPURPL · SECURITY REPORT</div><h1>Security audit</h1><div class="sub">A developer-readable explanation of what was checked, what was found, and what to do next.</div><div class="meta"><div><b>Repository</b><span>' +
  pdfEscape(report.repository) + '</span></div><div><b>Audit ID</b><span>' + pdfEscape(detail.id) + '</span></div><div><b>Generated</b><span>' + pdfEscape(new Date().toLocaleString("en-US")) +
  '</span></div><div><b>Source</b><span>' + pdfEscape(report.source_kind ?? "repository") + '</span></div><div><b>Commit</b><span><code>' +
  pdfEscape(report.commit_sha ?? "Not provided") + '</code></span></div></div></header>' +
  '<section class="section"><h2>Executive summary</h2><p class="notice">' +
  (findings.length ? 'The audit reported ' + findings.length + ' finding(s). Start with critical and high severity items, then review medium and low severity signals.' : 'No findings were reported by the configured checks. This does not prove that the repository is secure.') +
  ' ' + (report.score.score_status === "ready" ? 'The observed-risk score is available.' : 'A numeric score is withheld because complete-coverage requirements were not met.') +
  '</p><div class="cards"><div class="card"><b>' + scoreText + '</b><span>Observed-risk score</span></div><div class="card"><b>' + scored.length +
  '</b><span>Scored findings</span></div><div class="card"><b>' + (counts.critical + counts.high) + '</b><span>Critical + high</span></div><div class="card"><b>' +
  (coveragePercent === null ? '—' : coveragePercent + '%') + '</b><span>Check execution coverage</span></div></div></section>' +
  '<section class="section grid"><div><h2>Finding breakdown</h2>' + chart + '</div><div><h2>How to read this report</h2><p><b>Severity</b> helps prioritize investigation; it is not proof an issue can be exploited.</p><p><b>Detected</b> means a scanner produced a signal supported by evidence. Confirm exploitability in the real application before treating it as a confirmed vulnerability.</p><p><b>Score withheld</b> means coverage or execution was incomplete. Do not interpret it as a clean bill of health.</p></div></section>' +
  '<section class="section"><h2>What was checked</h2><p>GrePurpl uses static analysis. It reads source files and configuration; it does not execute the application.</p><table><thead><tr><th>Engine</th><th>Status</th><th>Version</th><th>Details</th></tr></thead><tbody>' +
  (engineRows || '<tr><td colspan="4">No engine metadata was stored.</td></tr>') + '</tbody></table><p>' +
  (coverage ? 'Checks executed: ' + coverage.executed_checks + ' of ' + coverage.applicable_checks + '. Failed: ' + coverage.failed_checks +
    '. Skipped engine checks: ' + skippedEngineChecks + '. Skipped source-scope checks: ' + skippedNonEngineChecks + '.' :
    'Detailed check coverage was not included in the stored report.') +
  '</p>' + (inventory ? '<p><b>Repository inventory:</b> ' + (inventory.files_analyzed ?? '—') + ' analyzed of ' +
    (inventory.files_seen ?? '—') + ' seen files · Languages: ' + pdfEscape(inventory.languages?.join(", ") || "not identified") +
    ' · Manifests: ' + pdfEscape(inventory.manifests?.join(", ") || "none listed") + ' · Technologies: ' +
    pdfEscape(technologyNames.join(", ") || "not identified") + '.</p>' : '') +
  (report.language_check_coverage ? '<p class="muted">Language rows show execution of GrePurpl’s configured Semgrep rules only. They do not represent complete language coverage or measured detection quality.</p><table><thead><tr><th>Language</th><th>Configured rules</th><th>Executed</th><th>Execution status</th></tr></thead><tbody>' +
  Object.entries(report.language_check_coverage).map(([language, item]) => '<tr><td>' + pdfEscape(language) + '</td><td>' + item.applicable_checks + '</td><td>' + item.executed_checks + '</td><td>' + pdfEscape(item.status.replace(/_/g, " ")) + '</td></tr>').join("") + '</tbody></table>' : '') + '</section>' +
  (taintFlows.length ? '<section class="section"><h2>Static taint investigation signals</h2><p class="muted">These source-to-sink paths are heuristic investigation leads, not confirmed vulnerabilities and are not included in the observed-risk score.</p><table><thead><tr><th>Category</th><th>Source</th><th>Sink</th><th>Location</th><th>Function</th></tr></thead><tbody>' +
    taintFlows.map((flow) => '<tr><td>' + pdfEscape(flow.category) + '</td><td>' + pdfEscape(flow.source) + ' · line ' + flow.source_line + '</td><td>' + pdfEscape(flow.sink) + ' · line ' + flow.sink_line + '</td><td><code>' + pdfEscape(flow.file_path) + '</code></td><td>' + pdfEscape(flow.symbol) + '</td></tr>').join("") +
    '</tbody></table></section>' : '') +
  (diff?.previous_audit_id ? '<section class="section"><h2>Since the previous scan</h2><div class="cards"><div class="card"><b>' + (diff.resolved?.length ?? 0) +
  '</b><span>Resolved</span></div><div class="card"><b>' + (diff.new?.length ?? 0) + '</b><span>New</span></div><div class="card"><b>' + (diff.unchanged ?? 0) +
  '</b><span>Unchanged</span></div></div><p class="muted">Comparison is based on stored before/after audit records.</p></section>' : '') +
  '<section class="section"><h2>Findings and recommended next steps</h2>' + (scored.length ? scored.map((f, i) => renderFinding(f, i)).join("") : '<p>No scored findings were stored for this audit.</p>') + '</section>' +
  (excluded.length ? '<section class="section break"><h2>Test and demo findings (not scored)</h2><p class="muted">These are retained for visibility but excluded from the production observed-risk score.</p>' + excluded.map((f, i) => renderFinding(f, i, true)).join("") + '</section>' : '') +
  '<section class="section break"><h2>Coverage limits and important caveats</h2><ul class="limitations">' + (report.limitations ?? []).map((item) => '<li>' + pdfEscape(item) + '</li>').join("") +
  '</ul><p class="notice"><b>Important:</b> This is an evidence-backed static assessment, not a penetration test or a guarantee of security. Validate findings in context before changing production code.</p></section>' +
  '<footer class="footer">GrePurpl · Audit ' + pdfEscape(detail.id) + ' · Generated ' + new Date().toISOString() + ' · Keep this report with the commit and remediation record.</footer>' +
  '<script>window.addEventListener("load",()=>setTimeout(()=>window.print(),350));</script></body></html>';
  const popup = existingPopup ?? window.open("", "_blank");
  if (!popup) return false;
  popup.document.open();
  popup.document.write(html);
  popup.document.close();
  return true;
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
  const [loaded, setDetail] = useState<Detail | null>(null);
  const detail = demo ? SAMPLE.projects.find((p) => p.id === params.get("id")) ?? SAMPLE.detail : loaded;
  const [flash, setFlash] = useState("");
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
        // A scan started before signing in: from the link, or remembered by this browser.
        const claim = new URLSearchParams(window.location.search).get("claim") ?? loadScan()?.id;
        if (claim) {
          const result = await api(`/v1/public/scans/${claim}/claim`, { method: "POST" });
          if (cancelled) return;
          if (result.ok || result.status === 404) clearScan();
          if (result.ok) {
            const list = await api<{ audits: Audit[] }>("/v1/audits?limit=50");
            if (cancelled) return;
            const done = list.data?.audits?.some((x) => x.audit_id === claim && x.status === "completed");
            router.replace(done ? `/dashboard?v=audit&id=${claim}` : "/dashboard?v=audits");
          } else if (window.location.search.includes("claim=")) {
            setFlash("We couldn’t attach that scan.");
            router.replace("/dashboard");
          }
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

  const newest = Object.values(Object.fromEntries([...audits].filter((a) => a.status === "completed").sort((a, b) => a.created_at.localeCompare(b.created_at)).map((a) => [a.repository, a.audit_id]))).slice(-10).join(",");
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

  const scanForm = <ScanForm engines={ENGINES} onSubmit={startScan} onUpload={upload} />;

  const list = (rows: Audit[], allowRescan = false) => rows.length === 0 ? <p>No scan yet.</p> : (
    <ul className="rows">{rows.map((a) => {
      const rescanPending = audits.some((item) => item.repository === a.repository && PENDING(item));
      return (
        <li key={a.audit_id} className="line between">
          <button disabled={a.status !== "completed"} onClick={() => go("audit", a.audit_id)}>
            <span><b>{a.repository}</b><small>{a.source_kind} · {date(a.created_at)}{a.error ? ` · ${a.error}` : ""}</small></span><em className={`st ${a.status}`}>{a.status}</em>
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
    const source = audits.find((a) => a.audit_id === p.id)?.source_kind ?? "github";
    const fixes = p.findings.filter((f) => f.package && f.fixed_versions?.length);
    const command = source === "domain" ? "" : `grepurpl-fix ${source.includes("zip") ? "--zip app.zip" : repoUrl(repo)} --patch-out fix.diff`;
    const done = p.diff?.previous_audit_id ? p.diff.resolved?.length ?? 0 : 0;
    return (
      <section key={p.id} className="panel">
        <div className="line between"><h2>{repo}</h2><em className={done ? "st completed" : ""}>{done ? `${done} resolved by rescan` : "Not verified yet"}</em></div>
        <ol className="story">
          <li className="on"><b>Detected</b><p>{p.findings.length} open finding(s).</p><button className="b ghost" onClick={() => go("audit", p.id)}>See the evidence</button></li>
          <li className={fixes.length ? "on" : ""}><b>Proposed fix</b>
            {fixes.length ? <><pre>{fixes.map((f) => `+ ${f.package} ${f.fixed_versions?.[0]}   # ${f.evidence.file_path}`).join("\n")}</pre><p>To get a reviewable diff, run:</p><pre>{command}</pre><button className="b ghost" onClick={() => copy(command)}>Copy command</button></>
              : source === "domain" ? <p>Domain-only findings require changes in the website or hosting configuration. Connect the corresponding source repository to enable code-level remediation.</p>
              : <p>No dependency upgrade to propose. Fix the code, or hand a finding to your coding agent.</p>}</li>
          <li><b>Rescan</b><p>After merging your fix, run the same checks again.</p>
            {source.includes("zip") ? <button className="b ghost" onClick={() => go("scan")}>Upload the fixed .zip</button>
              : source === "domain" ? <button className="b" onClick={() => act("/v1/domain-audits", { method: "POST", body: JSON.stringify({ domain_url: `https://${repo}`, authorization_confirmed: true }) }, "Domain rescan queued.")}>Rescan domain</button>
              : <button className="b" onClick={() => act("/v1/audits", { method: "POST", body: JSON.stringify({ repository_url: repoUrl(repo) }) }, "Rescan queued.")}>Rescan now</button>}</li>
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
    ...audits.map((a) => ({ id: a.audit_id, at: a.created_at, kind: a.status === "failed" ? "scan_failed" : a.status === "completed" ? "scan_completed" : "scan_started", title: a.repository, detail: a.error ?? a.status })),
    ...allRows.map((f) => ({ id: `${f.auditId}:${f.title}`, at: audits.find((a) => a.audit_id === f.auditId)?.created_at ?? "", kind: "finding_detected", title: f.title, detail: `${f.severity} · ${f.repo} · ${f.evidence.file_path}` })),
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
  views["security-events"] = <section className="panel"><h2>Security events</h2><p>Events are derived from persisted audit and finding records.</p>{eventRows.length ? <ul className="rows">{eventRows.map((e) => <li key={e.id} className="line"><span><b>{e.kind.replace(/_/g, " ")}</b><small>{e.title} · {e.detail}</small></span><time>{e.at ? date(e.at) : "—"}</time></li>)}</ul> : <p>No security events recorded yet.</p>}</section>;
  views["scan-history"] = <section className="panel"><h2>Scan history</h2><p>Every scan submitted to this workspace, including failed and in-progress jobs.</p>{list(timeline)}</section>;
  views["security-reports"] = <section className="panel"><h2>Security reports</h2><p>Download the canonical report and normalized findings for any completed audit.</p>{completed.length ? <ul className="rows">{completed.map((a) => <li key={a.audit_id}><span><b>{a.repository}</b><small>{date(a.created_at)} · {a.audit_id}</small></span><span className="line"><button className="b ghost" onClick={() => void exportPdfAudit(a.audit_id)}>PDF</button><button className="b ghost" onClick={() => void exportAudit(a.audit_id)}>JSON</button></span></li>)}</ul> : <p>Reports appear after an audit completes.</p>}</section>;
  views["risk-trends"] = <section className="panel"><h2>Risk trends</h2><p>Finding severity across completed scans currently loaded for this workspace. This is a scan-level snapshot, not a prediction.</p>{SEV.map((s) => <div key={s} className="line between"><span>{s}</span><span>{severityCount(s)}</span></div>)}<p>{completed.length} completed scans · {allRows.length} findings in the latest project snapshots.</p></section>;
  views["remediation-performance"] = <section className="panel"><h2>Remediation performance</h2><p>Measured only from comparable before/after audit records. No estimated savings or simulated success rates.</p>{projects.length ? <ul className="rows">{projects.map((p) => <li key={p.id}><span><b>{p.report.repository}</b><small>{p.diff?.previous_audit_id ? `${p.diff.resolved?.length ?? 0} resolved · ${p.diff.unchanged ?? 0} unchanged · ${p.diff.new?.length ?? 0} new` : "Baseline only — rescan to measure remediation"}</small></span><button className="b ghost" onClick={() => go("audit", p.id)}>Evidence</button></li>)}</ul> : <p>Complete at least one audit to establish a baseline.</p>}</section>;
  views.evidence = <section className="panel"><h2>Exportable evidence</h2><p>Export the stored report, findings and before/after comparison for an individual audit.</p>{completed.length ? <ul className="rows">{completed.map((a) => <li key={a.audit_id}><span><b>{a.repository}</b><small>{a.audit_id} · {date(a.created_at)}</small></span><button className="b ghost" onClick={() => void exportAudit(a.audit_id)}>Download evidence</button></li>)}</ul> : <p>No completed audit evidence is available yet.</p>}</section>;
  views["team-access"] = <section className="panel"><h2>Team and access</h2><p>Current authenticated identity and session controls.</p><p><b>{email || "Authenticated user"}</b></p><p>Multi-member invitations and role-based workspace membership are not enabled by the current identity schema. This page will not claim to manage seats it cannot enforce.</p><button className="b ghost" onClick={signOut}>Sign out</button></section>;
  views.billing = <section className="panel"><h2>Billing and plan</h2><p>Billing is not connected to a payment provider in this deployment. No subscription, invoice or payment status is fabricated.</p><Link className="b" href="/pricing">View available plans</Link></section>;
  views.github = <section className="panel"><h2>GitHub</h2><p>Manage GitHub access and repository connections through the existing setup flow.</p><Link href="/docs">GitHub setup guide</Link></section>;
  views["github-actions"] = <section className="panel"><h2>GitHub Actions</h2><p>Run GrePurpl security checks in your pull request workflow.</p><pre>{"jobs:\\n  grepurpl:\\n    uses: christopherdikesa/grepurpl/.github/workflows/grepurpl-security.yml@main"}</pre><Link href="/docs">Workflow setup guide</Link></section>;
  views.mcp = <section className="panel"><h2>MCP</h2><p>Connect your local coding agent to GrePurpl.</p><pre>claude mcp add grepurpl -- grepurpl-mcp</pre><Link href="/docs">MCP setup guide</Link></section>;
  views.repositories = <section className="panel"><h2>Connected repositories</h2><p>Repositories with scans are listed in Projects. Dedicated connection management is not implemented yet.</p><button className="b" onClick={() => go("audits")}>Open projects</button></section>;
  const current = view === "audit" ? "audits" : view;

  if (!ready) return <div className="dash" data-theme={theme}><p className="loading">Loading your dashboard…</p></div>;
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
          {pending && <ScanArena scans={audits.filter(PENDING)} />}
          {views[view] ?? views.overview}
        </div>
      </main>
    </div>
  );
}

export default function Page() {
  return <Suspense><Dashboard /></Suspense>;
}
