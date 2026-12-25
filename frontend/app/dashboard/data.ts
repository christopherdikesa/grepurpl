export type Audit = { audit_id: string; status: string; repository: string; source_kind: string; created_at: string; error: string | null };
export type Schedule = { id: string; repository: string; interval_hours: number; enabled: boolean; next_run_at: string };
export type Message = { id: string; sender: string; body: string };
export type Agent = { key: string; team: string; role: string; tagline: string; can_do_now: string[]; coming: string[] };
export type Finding = { title: string; severity: string; description: string; evidence: { file_path: string; start_line: number | null; source: string }; cwe_ids: string[]; package?: string; fixed_versions?: string[] };
export type Report = { repository: string; score: { score_status: string }; limitations: string[] };
export type Diff = { previous_audit_id: string | null; new?: { title: string }[]; resolved?: { title: string }[]; unchanged?: number };
export type Detail = { id: string; report: Report; findings: Finding[]; diff: Diff | null };

const f = (severity: string, title: string, file_path: string, source: string, start_line: number, pkg?: string, fix?: string): Finding =>
  ({ severity, title, description: "Sample finding used to preview the interface.", evidence: { file_path, start_line, source }, cwe_ids: [], package: pkg, fixed_versions: fix ? [fix] : [] });
const when = "2026-12-20T09:00:00Z";
export const SAMPLE = {
  audits: [{ audit_id: "demo", status: "completed", repository: "acme/api", source_kind: "github", created_at: when, error: null }] as Audit[],
  schedules: [{ id: "s", repository: "acme/api", interval_hours: 24, enabled: true, next_run_at: when }] as Schedule[],
  messages: [{ id: "m", sender: "yellow", body: "Sample message: the latest scan of acme/api is ready." }] as Message[],
  agents: ["red", "blue", "green", "yellow"].map((key) => ({ key, team: `${key} team`, role: "Sample role", tagline: "Preview", can_do_now: [], coming: [] })) as Agent[],
  detail: { id: "demo", report: { repository: "acme/api", score: { score_status: "withheld" }, limitations: ["Static analysis only; nothing was executed."] },
    findings: [f("critical", "Hardcoded secret (redacted)", "config/settings.py", "gitleaks", 12), f("high", "SQL built from user input", "api/users.py", "semgrep", 41), f("medium", "requests leaks Authorization header on redirect", "requirements.txt", "trivy", 3, "requests", "2.32.4")],
    diff: { previous_audit_id: "x", new: [], resolved: [{ title: "Outdated PyYAML" }], unchanged: 3 } } as Detail,
};
