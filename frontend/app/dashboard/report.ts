/** Pure HTML renderer for GrePurpl's printable audit report. */
import type { Detail, Finding } from "./data";
import { ART, LOGO } from "./reportAssets";

const LEVELS = ["critical", "high", "medium", "low", "info", "unknown"] as const;
const CODE_ENGINES = ["semgrep", "trivy", "osv", "gitleaks", "hardening", "checkov", "zizmor"];
const ENGINE_NAMES: Record<string, string> = {
  semgrep: "Semgrep", trivy: "Trivy", osv: "OSV-Scanner", gitleaks: "Gitleaks",
  hardening: "Hardening", checkov: "Checkov", zizmor: "Zizmor",
};
const TEST_PATH = /(^|\/)(tests?|__tests__|benchmarks?|fixtures|harness|examples?)(\/|$)/i;

const esc = (value: unknown): string => String(value ?? "").replace(/[&<>"']/g, (char) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
}[char] ?? char));

const level = (finding: Finding): string => {
  const severity = String(finding.severity ?? "unknown").toLowerCase();
  return (LEVELS as readonly string[]).includes(severity) ? severity : "unknown";
};
const rank = (finding: Finding): number => LEVELS.indexOf(level(finding) as typeof LEVELS[number]);
const title = (value: string): string => value.replace(/_/g, " ").replace(/^\w/, (char) => char.toUpperCase());
const pill = (severity: string): string => '<span class="pill ' + esc(severity) + '">' + esc(title(severity)) + "</span>";
const compareVersions = (a: string, b: string): number => a.localeCompare(b, "en", { numeric: true, sensitivity: "base" });

function findingKeys(finding: Finding): string[] {
  const keys: string[] = [];
  if (finding.finding_id) keys.push("id:" + finding.finding_id);
  keys.push("fallback:" + JSON.stringify([
    finding.title, level(finding), finding.evidence?.file_path ?? "",
    finding.evidence?.source ?? "", finding.evidence?.rule_id ?? "",
    finding.evidence?.start_line ?? null, finding.evidence?.end_line ?? null,
    finding.package ?? "", finding.installed_version ?? "",
  ]));
  return keys;
}

function uniqueFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  return findings.filter((finding) => {
    const keys = findingKeys(finding);
    if (keys.some((key) => seen.has(key))) return false;
    keys.forEach((key) => seen.add(key));
    return true;
  });
}

function where(finding: Finding): string {
  const evidence = finding.evidence;
  if (!evidence?.file_path) return "Not provided";
  const start = evidence.start_line;
  const end = evidence.end_line;
  return evidence.file_path + (start != null ? ":" + start + (end != null && end !== start ? "-" + end : "") : "");
}

function shortRule(value: string): string {
  return value.replace(/^app\.rules\.(grepurpl|cerbere)\./, "");
}

function table(headers: string[], rows: string[], className = ""): string {
  return '<table class="' + esc(className) + '"><thead><tr>' +
    headers.map((header) => "<th>" + esc(header) + "</th>").join("") +
    "</tr></thead><tbody>" + (rows.length ? rows.join("") : '<tr><td colspan="' + headers.length + '">No data recorded.</td></tr>') +
    "</tbody></table>";
}

function row(cells: string[]): string {
  return "<tr>" + cells.map((cell) => "<td>" + cell + "</td>").join("") + "</tr>";
}

/** Returns the lowest listed fixed version above the installed version, preferring the same major line. */
function fixFor(finding: Finding): string | undefined {
  const installed = finding.installed_version ?? "";
  const newer = (finding.fixed_versions ?? []).filter((version) => !installed || compareVersions(version, installed) > 0).sort(compareVersions);
  return newer.find((version) => version.split(".")[0] === installed.split(".")[0]) ?? newer[0];
}

function packageGroups(findings: Finding[]) {
  const groups = new Map<string, Finding[]>();
  for (const finding of findings) {
    if (!finding.package) continue;
    const key = [finding.package, finding.installed_version ?? "", finding.evidence?.file_path ?? ""].join("\n");
    groups.set(key, [...(groups.get(key) ?? []), finding]);
  }
  return [...groups.values()].map((items) => {
    const fixes = items.map(fixFor);
    const candidates = fixes.filter((version): version is string => Boolean(version)).sort(compareVersions);
    return {
      items: [...items].sort((a, b) => rank(a) - rank(b)),
      name: items[0].package ?? "Dependency",
      installed: items[0].installed_version ?? "—",
      file: items[0].evidence?.file_path ?? "Not provided",
      severity: LEVELS[Math.min(...items.map(rank))],
      // The highest per-advisory minimum is needed to address every advisory in this group.
      target: candidates[candidates.length - 1],
      partial: fixes.some((version) => !version),
    };
  }).sort((a, b) => LEVELS.indexOf(a.severity) - LEVELS.indexOf(b.severity) || b.items.length - a.items.length);
}

type InventoryExtras = {
  files_seen?: number;
  files_analyzed?: number;
  file_count?: number;
  technologies?: Array<string | { name?: string }>;
  frameworks?: string[];
  taint_flows?: Array<{
    category: string; file_path: string; source: string; sink: string;
    source_line: number; sink_line: number; symbol?: string; excerpt?: string;
  }>;
};

export function buildReportHtml(detail: Detail, now = new Date()): string {
  const report = detail.report;
  const allFindings = detail.findings ?? [];
  const excludedList = uniqueFindings(report.non_scored_findings ?? []);
  const excludedKeys = new Set(excludedList.flatMap(findingKeys));
  const scored = uniqueFindings(allFindings.filter((finding) => !findingKeys(finding).some((key) => excludedKeys.has(key))))
    .sort((a, b) => rank(a) - rank(b));
  const deps = packageGroups(scored);
  const codeFindings = scored.filter((finding) => !finding.package);
  const counts = LEVELS.map((severity) => ({ severity, count: scored.filter((finding) => level(finding) === severity).length }));
  const criticalHigh = counts[0].count + counts[1].count;
  const testPathCount = scored.filter((finding) => TEST_PATH.test(finding.evidence?.file_path ?? "")).length;
  const complete = report.score?.score_status === "ready" && typeof report.score.score === "number" && Number.isFinite(report.score.score);
  const score = complete ? String(report.score.score) + "/100" : "Withheld";
  const generated = Number.isNaN(now.getTime()) ? "Date unavailable" : now.toISOString().replace("T", " ").slice(0, 16) + " UTC";
  const commit = report.commit_sha ?? "";
  const engines = report.engines ?? [];
  const isDomain = report.source_kind === "domain";
  const notRun = isDomain ? [] : CODE_ENGINES.filter((engine) => !engines.some((item) => item.engine === engine));
  const unsuccessful = engines.filter((engine) => engine.status !== "success").map((engine) => engine.engine);
  const gaps = [...new Set([...notRun, ...unsuccessful])];
  const inventory = (report.inventory ?? {}) as InventoryExtras & { manifests?: string[] };
  const technologyNames = [...new Set((inventory.technologies ?? []).map((item) =>
    typeof item === "string" ? item : item.name ?? "").filter(Boolean))];
  const technologies = technologyNames.length ? technologyNames : inventory.frameworks ?? [];
  const coverage = report.coverage;

  const actions = [
    ...deps.map((group) => ({
      severity: group.severity,
      action: group.target
        ? "Upgrade <b>" + esc(group.name) + "</b> from " + esc(group.installed) + " to at least " + esc(group.target)
        : "Review <b>" + esc(group.name) + "</b> " + esc(group.installed) + ": no fixed version is listed",
      scope: String(group.items.length) + " advisory/advisories in " + esc(group.file) +
        (group.partial ? "; some advisories list no fixed version" : ""),
    })),
    ...codeFindings.map((finding) => ({
      severity: level(finding),
      action: "Review <b>" + esc(shortRule(finding.title)) + "</b>" +
        (TEST_PATH.test(finding.evidence?.file_path ?? "") ? " (test or sample path)" : ""),
      scope: "<code>" + esc(where(finding)) + "</code>",
    })),
  ].sort((a, b) => LEVELS.indexOf(a.severity as typeof LEVELS[number]) - LEVELS.indexOf(b.severity as typeof LEVELS[number]));

  const conclusion = scored.length
    ? scored.length + " signal(s) are in scope for scoring, including " + criticalHigh + " rated critical or high. These signals have not been confirmed as exploitable."
    : "The checks that ran reported no scored signal. This does not establish that the code is secure.";

  const cover = '<section class="cover">' +
    '<div class="art"><img src="' + ART + '" alt=""></div>' +
    '<div class="brand"><img src="' + LOGO + '" alt=""><span>grepurpl</span></div>' +
    '<h1>Security assessment report</h1><p class="repo">' + esc(report.repository) + '</p>' +
    '<div class="status ' + (complete ? "ok" : "warn") + '"><b>' + (complete ? "Assessment complete" : "Incomplete assessment") +
    '</b><span>' + (complete ? "Observed-risk score: " + score : "No score is given." +
      (gaps.length ? " Not covered or unsuccessful: " + esc(gaps.map((id) => ENGINE_NAMES[id] ?? id).join(", ")) + "." : " Coverage was incomplete or the score was withheld.")) +
    '</span></div><dl>' +
    [["Report date", generated], ["Commit", commit || "Not provided"], ["Source", report.source_kind ?? "repository"], ["Audit ID", detail.id]]
      .map(([key, value]) => "<div><dt>" + esc(key) + "</dt><dd>" + esc(value) + "</dd></div>").join("") +
    '</dl><p class="note">Static assessment. This is not a penetration test or a certification.</p></section>';

  const summary = '<section class="page"><h2><span>1. Executive summary</span><img src="' + LOGO + '" alt=""></h2>' +
    '<p class="lead">' + esc(conclusion) + '</p><div class="tiles">' +
    counts.slice(0, 4).map((item) => '<div class="tile ' + item.severity + '"><b>' + item.count + '</b><span>' + esc(title(item.severity)) + '</span></div>').join("") +
    '</div><p>' + excludedList.length + " signal(s) from tests or demos are excluded from scoring and listed in the appendix." +
    (testPathCount ? " " + testPathCount + " scored signal(s) are located in paths that resemble tests or sample code; verify whether those files ship." : "") +
    '</p>' + (detail.diff?.previous_audit_id ? '<p>Since the previous scan: ' + (detail.diff.new?.length ?? 0) + " new, " +
      (detail.diff.resolved?.length ?? 0) + " resolved, " + (detail.diff.unchanged ?? 0) + " unchanged.</p>" : "") +
    '<h3>Recommended actions, by severity</h3>' +
    (actions.length ? table(["#", "Severity", "Action", "Scope"], actions.map((action, index) =>
      row([String(index + 1), pill(action.severity), action.action, action.scope])), "actions") : "<p>No action arises from the scored results.</p>") +
    '<p class="small">Before upgrading, check that the target version is allowed by your dependency constraints, then run the audit again.</p></section>';

  const engineRows = engines.map((engine) => row([
    esc(ENGINE_NAMES[engine.engine] ?? engine.engine),
    engine.status === "success" ? "Executed" : esc(title(engine.status)),
    esc((engine.version ?? "—").replace(/^Version:\s*/, "")),
    esc(engine.error ?? "—"),
  ]));
  for (const engine of notRun) engineRows.push(row([esc(ENGINE_NAMES[engine] ?? engine), "<b>Not run</b>", "—", "No result was stored for this engine."]));

  const languageRows = report.language_check_coverage
    ? Object.entries(report.language_check_coverage).map(([language, item]) => row([
      esc(language), String(item.applicable_checks), String(item.executed_checks), esc(title(item.status)),
    ]))
    : [];

  const filesAnalyzed = inventory.files_analyzed ?? inventory.file_count;
  const filesSeen = inventory.files_seen;
  const inventoryText = [
    "Files analysed: " + (filesAnalyzed == null ? "not recorded" : String(filesAnalyzed)) +
      (filesSeen == null ? "" : " of " + filesSeen + " seen"),
    "Technologies detected: " + technologies.join(", "),
    "Manifests: " + ((inventory.manifests ?? []).join(", ") || "none recorded"),
  ].join(". ") + ".";

  const scope = '<section class="page"><h2><span>2. Scope and coverage</span><img src="' + LOGO + '" alt=""></h2>' +
    table(["Engine", "Result", "Version", "Details"], engineRows.length ? engineRows : [row(["—", "No engine metadata", "—", "No engine result was stored."])]) +
    '<p>' + (coverage
      ? "Checks executed: " + coverage.executed_checks + " of " + coverage.applicable_checks +
        " (" + coverage.failed_checks + " failed, " + coverage.skipped_checks + " skipped)."
      : "Check coverage was not stored for this audit.") + '</p>' +
    '<h3>Repository inventory</h3><p>' + esc(inventoryText) + '</p>' +
    (report.language_check_coverage ? '<h3>Configured code rules by language</h3>' +
      table(["Language", "Rules available", "Rules executed", "Execution status"], languageRows) +
      '<p class="small">These figures describe execution of configured rules. They do not represent complete language coverage or measured detection quality.</p>' : "") +
    '</section>';

  const findingCard = (finding: Finding, index: number): string =>
    '<article class="finding ' + level(finding) + '"><header>' + pill(level(finding)) +
    '<span>F-' + String(index + 1).padStart(3, "0") + '</span></header>' +
    '<h4>' + esc(shortRule(finding.title)) + '</h4><p>' + esc(finding.description || "The scanner gave no further explanation.") + '</p>' +
    '<p class="meta"><b>Location</b> <code>' + esc(where(finding)) + '</code><br><b>Detected by</b> ' +
    esc(finding.evidence?.source ?? "Not recorded") +
    (finding.evidence?.rule_id ? '<br><b>Rule</b> <code>' + esc(finding.evidence.rule_id) + '</code>' : "") +
    (finding.status ? '<br><b>Evidence status</b> ' + esc(title(finding.status)) : "") +
    (finding.cwe_ids?.length ? '<br><b>Weakness</b> ' + esc(finding.cwe_ids.join(", ")) : "") +
    (finding.cvss_vector ? '<br><b>CVSS vector</b> <code>' + esc(finding.cvss_vector) + '</code>' : "") +
    '</p>' + (TEST_PATH.test(finding.evidence?.file_path ?? "") ?
      '<p class="flag">This path resembles test or sample code. Confirm whether it is shipped before prioritising it.</p>' : "") +
    (finding.fixed_versions?.length ? '<p><b>Listed fixed versions:</b> ' + esc(finding.fixed_versions.join(", ")) + '</p>' : "") +
    '</article>';

  const dependencySections = deps.length ? deps.map((group) =>
    '<div class="pkg"><h4>' + esc(group.name) + " " + esc(group.installed) + " " + pill(group.severity) +
    '</h4><p class="meta">' + esc(group.file) +
    (group.target ? " · Suggested minimum covering listed advisories: <b>" + esc(group.target) + "</b>" : "") +
    (group.partial ? " · At least one advisory has no fixed version listed." : "") + '</p>' +
    table(["Severity", "Advisory", "Summary", "Fixed versions"], group.items.map((finding) => row([
      pill(level(finding)), esc(finding.title), esc(finding.description || "No summary supplied."),
      esc((finding.fixed_versions ?? []).join(", ") || "Not listed"),
    ])), "adv") + '</div>'
  ).join("") : "<p>None reported.</p>";

  const findingsSection = '<section class="page"><h2><span>3. Scored findings</span><img src="' + LOGO + '" alt=""></h2>' +
    '<h3>Vulnerable dependencies</h3><p class="small">An advisory indicates that a version is affected. This report does not determine whether the vulnerable function is reachable at runtime or whether the package is shipped.</p>' +
    dependencySections + '<h3>Code and configuration</h3>' +
    (codeFindings.length ? codeFindings.map(findingCard).join("") : "<p>None reported.</p>") + '</section>';

  const flows = inventory.taint_flows ?? [];
  const appendixA = excludedList.length || flows.length
    ? '<section class="page"><h2><span>Appendix A. Signals not scored</span><img src="' + LOGO + '" alt=""></h2>' +
      (excludedList.length ? table(["Severity", "Finding", "Location"], [...excludedList].sort((a, b) => rank(a) - rank(b)).map((finding) =>
        row([pill(level(finding)), esc(shortRule(finding.title)), "<code>" + esc(where(finding)) + "</code>"])), "compact") : "") +
      (flows.length ? '<h3>Static data flows to review</h3><p class="small">These source-to-sink paths are investigation leads, not confirmed vulnerabilities and are not included in the observed-risk score.</p>' +
        table(["Category", "Source", "Sink", "File", "Lines", "Function"], flows.map((flow) => row([
          esc(title(flow.category)), esc(flow.source), esc(flow.sink), "<code>" + esc(flow.file_path) + "</code>",
          String(flow.source_line) + "–" + String(flow.sink_line), esc(flow.symbol ?? "—"),
        ])), "compact") : "") + '</section>'
    : "";

  const limitations = (report.limitations ?? []).filter((item) => !/^(The result covers|Engine ')/.test(item));
  const appendixB = '<section class="appendix-b"><h2><span>Appendix B. Method and limitations</span><img src="' + LOGO + '" alt=""></h2>' +
    '<h3>How to read severity</h3><p>Severity is the rating reported by the scanner. It helps order the work and is not proof that an issue can be exploited.</p>' +
    '<h3>Limitations</h3><ul>' +
    (limitations.length ? limitations.map((item) => "<li>" + esc(item) + "</li>").join("") : "<li>No additional limitations were stored with this audit.</li>") +
    (gaps.length ? "<li>No successful result is available from: " + esc(gaps.map((id) => ENGINE_NAMES[id] ?? id).join(", ")) + ".</li>" : "") +
    '</ul>' + (report.rules_digest ? '<p class="small">Rule set digest: <code>' + esc(report.rules_digest) + '</code></p>' : "") +
    '<p class="note"><b>Important:</b> This is an evidence-backed static assessment, not a penetration test or a guarantee of security. Validate findings in context before changing production code.</p></section>';

  const css = [
    "@page{size:A4;margin:20mm 18mm 22mm;@bottom-left{content:\"GrePurpl · Security assessment\";font:8pt Arial,sans-serif;color:#6b6475}@bottom-right{content:\"Page \" counter(page) \" of \" counter(pages);font:8pt Arial,sans-serif;color:#6b6475}}",
    "@page:first{@bottom-left{content:\"\"}@bottom-right{content:\"\"}}",
    "*{box-sizing:border-box;-webkit-print-color-adjust:exact;print-color-adjust:exact}",
    "body{margin:0;font:9.5pt/1.5 Arial,Helvetica,sans-serif;color:#1c1624}",
    "h1{font-size:28pt;line-height:1.15;margin:12mm 0 6px}h2{display:flex;justify-content:space-between;align-items:center;font-size:15pt;color:#4c1d5c;margin:0 0 7mm;padding-bottom:8px;border-bottom:1.5pt solid #672d7a}h3{font-size:11pt;margin:7mm 0 3mm}h4{font-size:10pt;margin:6px 0 2px}h2,h3,h4{break-after:avoid}",
    "p{margin:0 0 8px}code{font:8.5pt Consolas,Menlo,monospace;overflow-wrap:anywhere}.small,.note{font-size:8pt;color:#6b6475}.lead{font-size:11.5pt}",
    ".page{break-before:page}h2 img{width:6mm;height:auto}.appendix-b{margin-top:10mm}.art{height:66mm;overflow:hidden;border-radius:4mm;margin-bottom:9mm}.art img{display:block;width:100%;height:100%;object-fit:cover;object-position:center;opacity:.9}.brand{display:flex;align-items:center;gap:3mm;font-size:18pt;font-weight:bold;color:#1c1624;letter-spacing:-.02em}.brand img{width:10mm;height:10mm}.repo{font-size:13pt;color:#4a4453;overflow-wrap:anywhere}",
    ".status{margin:8mm 0;padding:14px 16px;border-left:4pt solid}.status b{display:block;font-size:12pt}.status.warn{background:#fff6e5;border-color:#b45309}.status.ok{background:#ecfdf3;border-color:#15803d}",
    "dl{margin:8mm 0 5mm}dl div{display:flex;gap:12px;padding:7px 0;border-bottom:.5pt solid #ddd6e3}dt{width:30mm;color:#6b6475}dd{margin:0;overflow-wrap:anywhere}",
    ".tiles{display:flex;gap:8px;margin:14px 0}.tile{flex:1;padding:10px 12px;border:.75pt solid #ddd6e3;border-top:3pt solid}.tile b{display:block;font-size:20pt}",
    "table{width:100%;border-collapse:collapse;margin:6px 0 12px;font-size:8.5pt}th,td{text-align:left;vertical-align:top;padding:5px 7px;border-bottom:.5pt solid #ddd6e3;overflow-wrap:anywhere}th{background:#f4f0f7;font-size:8pt}thead{display:table-header-group}tr{break-inside:avoid}",
    ".actions td:first-child{width:8mm}.actions td:nth-child(2){width:19mm}.adv td:first-child,.compact td:first-child{width:19mm}.adv td:nth-child(2){width:35mm}.adv td:last-child{width:22mm}.compact td:last-child{width:55mm}",
    ".pill{display:inline-block;padding:1px 6px;border-radius:3px;font-size:7.5pt;font-weight:bold;color:#fff;background:#6b7280}.pill.critical{background:#7f1d1d}.pill.high{background:#c02626}.pill.medium{background:#a85b06}.pill.low{background:#1d4ed8}",
    ".tile.critical{border-top-color:#7f1d1d}.tile.high{border-top-color:#c02626}.tile.medium{border-top-color:#a85b06}.tile.low{border-top-color:#1d4ed8}",
    ".pkg{margin-bottom:7mm}.meta{font-size:8.5pt;color:#4a4453}.finding{break-inside:avoid;border:.75pt solid #ddd6e3;border-left:3pt solid #6b7280;padding:10px 12px;margin-bottom:10px}.finding header{display:flex;justify-content:space-between;color:#6b6475;font-size:8pt}",
    ".finding.critical{border-left-color:#7f1d1d}.finding.high{border-left-color:#c02626}.finding.medium{border-left-color:#a85b06}.finding.low{border-left-color:#1d4ed8}.flag{background:#fff6e5;padding:5px 8px;font-size:8.5pt;margin:0}",
    "@media print{.page,.finding{break-inside:auto}.finding{break-inside:avoid}thead{display:table-header-group}}",
  ].join("");

  return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<title>' + esc("GrePurpl security report - " + report.repository) + '</title><style>' + css + '</style></head><body>' +
    cover + summary + scope + findingsSection + appendixA + appendixB +
    '<script>window.addEventListener("load",function(){setTimeout(function(){window.print();},350);});</script></body></html>';
}
