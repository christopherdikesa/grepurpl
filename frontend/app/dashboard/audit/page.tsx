"use client";
import "../../grepurpl.css";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { api } from "@/lib/api";

type Finding = { title: string; severity: string; description: string; evidence: { file_path: string; start_line: number | null; source: string }; cwe_ids: string[]; package?: string; fixed_versions?: string[] };
type Report = { repository: string; score: { score_status: string }; limitations: string[] };
type Diff = { previous_audit_id: string | null; new?: { title: string }[]; resolved?: { title: string }[]; unchanged?: number };

function Detail() {
  const id = useSearchParams().get("id");
  const [report, setReport] = useState<Report | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [diff, setDiff] = useState<Diff | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    if (!id) return;
    (async () => {
      const [r, f, d] = await Promise.all([
        api<Report>(`/v1/audits/${id}`), api<{ findings: Finding[] }>(`/v1/audits/${id}/findings`), api<Diff>(`/v1/audits/${id}/diff`),
      ]);
      if (!r.ok || !r.data) return setError("We couldn't load that audit.");
      setReport(r.data); setFindings(f.data?.findings ?? []); setDiff(d.data);
    })();
  }, [id]);
  return (
    <div className="gp page">
      <Link href="/dashboard">← Dashboard</Link>
      {error && <p>{error}</p>}
      {report && (<>
        <h1>{report.repository}</h1>
        <p className="note">Score: {report.score.score_status === "ready" ? "ready" : "withheld until every check ran and findings are confirmed"}. A clean result is not proof the code is secure.</p>
        {diff?.previous_audit_id && <p>Since the previous audit: {diff.new?.length ?? 0} new, {diff.resolved?.length ?? 0} resolved, {diff.unchanged ?? 0} unchanged.</p>}
        <h2>Findings ({findings.length})</h2>
        <table><thead><tr><th>Severity</th><th>Finding</th><th>Where</th><th>Source</th></tr></thead><tbody>
          {findings.map((f, i) => (
            <tr key={i}><td>{f.severity}</td><td>{f.title}{f.package && f.fixed_versions?.length ? ` (fixed in ${f.fixed_versions.join(", ")})` : ""}</td><td>{f.evidence.file_path}{f.evidence.start_line ? `:${f.evidence.start_line}` : ""}</td><td>{f.evidence.source}</td></tr>
          ))}
        </tbody></table>
        <h2>What this audit did not cover</h2>
        <ul>{report.limitations.map((l) => <li key={l}>{l}</li>)}</ul>
      </>)}
    </div>
  );
}

export default function Page() {
  return <Suspense><Detail /></Suspense>;
}
