export type Audit = { audit_id: string; status: string; repository: string; source_kind: string; created_at: string; error: string | null };
export type Schedule = { id: string; repository: string; interval_hours: number; enabled: boolean; next_run_at: string };
export type Message = { id: string; sender: string; body: string };
export type Agent = { key: string; team: string; role: string; tagline: string; can_do_now: string[]; coming: string[] };
export type Finding = {
  finding_id?: string; title: string; severity: string; status?: string; description: string;
  evidence: { file_path: string; start_line: number | null; end_line?: number | null; source: string; rule_id?: string; evidence_hash?: string };
  cwe_ids: string[]; cvss_vector?: string | null; package?: string; installed_version?: string;
  fixed_versions?: string[];
};
export type Report = {
  repository: string;
  commit_sha?: string;
  source_kind?: string;
  score: { score_status: string; score?: number | null; score_label?: string; rationale?: string };
  coverage?: { applicable_checks: number; executed_checks: number; failed_checks: number; skipped_checks: number; execution_ratio?: number | null };
  inventory?: {
    files_seen?: number; files_analyzed?: number; bytes_analyzed?: number;
    languages?: string[]; manifests?: string[];
    technologies?: { name: string; version?: string | null; evidence?: string }[];
    taint_flows?: { category: string; file_path: string; source_line: number; sink_line: number; source: string; sink: string; symbol: string; excerpt: string }[];
    truncated?: boolean; parse_errors?: string[]; unsupported_files?: string[];
  };
  limitations: string[];
  engines?: { engine: string; status: string; version?: string; error?: string | null; findings?: Finding[] }[];
  findings?: Finding[];
  non_scored_findings?: Finding[];
  non_scored_findings_count?: number;
  language_check_coverage?: Record<string, { applicable_checks: number; executed_checks: number; status: string; source_complete?: boolean }>;
  rules_digest?: string;
  retrieval?: { skipped_files?: string[] };
  [key: string]: unknown;
};
export type Diff = { previous_audit_id: string | null; new?: { title: string }[]; resolved?: { title: string }[]; unchanged?: number };
export type Detail = { id: string; report: Report; findings: Finding[]; diff: Diff | null };

const f = (severity: string, title: string, file_path: string, source: string, start_line: number, pkg?: string, fix?: string): Finding =>
  ({ severity, title, description: "Sample finding used to preview the interface.", evidence: { file_path, start_line, source }, cwe_ids: [], package: pkg, fixed_versions: fix ? [fix] : [] });
const day = (n: number) => new Date(Date.UTC(2026, 11, 24 - n, 9)).toISOString();
const run = (id: string, repository: string, n: number): Audit => ({ audit_id: id, status: "completed", repository, source_kind: "github", created_at: day(n), error: null });
const project = (id: string, repository: string, findings: Finding[], resolved: number): Detail => ({
  id, findings,
  report: { repository, score: { score_status: "withheld" }, limitations: ["Static analysis only; nothing was executed."], engines: ["semgrep", "trivy", "gitleaks"].map((engine) => ({ engine, status: "success" })) },
  diff: { previous_audit_id: "x", new: [], resolved: Array.from({ length: resolved }, () => ({ title: "Sample" })), unchanged: findings.length },
});
const projects = [
  project("demo", "acme/api", [f("critical", "Hardcoded secret (redacted)", "config/settings.py", "gitleaks", 12), f("high", "SQL query built from user input", "api/users.py", "semgrep", 41), f("medium", "requests leaks Authorization header on redirect", "requirements.txt", "trivy", 3, "requests", "2.32.4")], 2),
  project("web", "acme/web", [f("high", "Unsanitised HTML rendered from request", "src/render.ts", "semgrep", 88), f("low", "Debug mode enabled", "src/server.ts", "semgrep", 7)], 1),
  project("jobs", "acme/worker", [f("medium", "Unsafe YAML loading", "requirements.txt", "trivy", 5, "pyyaml", "6.0.2")], 0),
];
export const SAMPLE = {
  audits: [run("demo", "acme/api", 0), run("web", "acme/web", 1), run("jobs", "acme/worker", 3), run("o1", "acme/api", 5), run("o2", "acme/web", 8), run("o3", "acme/api", 11)],
  schedules: [{ id: "s", repository: "acme/api", interval_hours: 24, enabled: true, next_run_at: day(-1) }] as Schedule[],
  messages: [{ id: "m", sender: "yellow", body: "Sample message: the latest scan of acme/api is ready." }] as Message[],
  agents: ["red", "blue", "green", "yellow"].map((key) => ({ key, team: `${key} team`, role: "Sample role", tagline: "Preview", can_do_now: [], coming: [] })) as Agent[],
  detail: projects[0],
  projects,
};
export type Repo = { full_name: string; private: boolean; default_branch: string | null; can_push: boolean };
