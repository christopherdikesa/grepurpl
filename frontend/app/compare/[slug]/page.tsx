import { notFound } from "next/navigation";
import PageShell from "../../PageShell";

const TOOLS: Record<string, { name: string; strengths: string[]; differs: string[]; missing: string[] }> = {
  snyk: {
    name: "Snyk",
    strengths: ["Mature dependency scanning with a large vulnerability database", "Code, container and infrastructure scanning in one platform", "IDE and CI integrations, and fix pull requests"],
    differs: ["grepurpl is built around a loop: find, fix, prove the fix with a second audit, then repeat on a schedule", "Plain-language results and four agents you can talk to, with an MCP server for your coding agent", "Every limit is shown next to the result, including what was not checked"],
    missing: ["A vulnerability database of our own (we use open databases through Trivy)", "IDE plugins, container and infrastructure coverage", "Support for many languages in code rules: only Python today", "Enterprise features such as SSO and policy management"],
  },
  semgrep: {
    name: "Semgrep",
    strengths: ["A fast, flexible engine with a very large rule ecosystem", "Custom rules written by your own team", "Mature CI integration"],
    differs: ["grepurpl uses the Semgrep engine itself, plus Trivy for dependencies and Gitleaks for secrets, then adds the fix-and-prove loop on top", "Verification that a fix really removed the finding, and scheduled re-scans", "Agent inbox and MCP server to run it from your coding agent"],
    missing: ["The breadth of rules Semgrep offers: our rule pack is small and Python-only", "Cross-file dataflow analysis at Semgrep's depth", "Custom rule authoring in our product"],
  },
};

export function generateStaticParams() {
  return Object.keys(TOOLS).map((slug) => ({ slug }));
}

export default async function Compare({ params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params;
  const tool = TOOLS[slug];
  if (!tool) notFound();
  return (
    <PageShell>
      <h1>grepurpl vs {tool.name}</h1>
      <p className="note">This is a description, not a benchmark. Measured results will be published on the <a href="/benchmarks">Benchmarks</a> page, with versions and raw data, before we claim a winner.</p>
      <h2>What {tool.name} does well</h2><ul>{tool.strengths.map((s) => <li key={s}>{s}</li>)}</ul>
      <h2>Where grepurpl is different</h2><ul>{tool.differs.map((s) => <li key={s}>{s}</li>)}</ul>
      <h2>What grepurpl does not have yet</h2><ul>{tool.missing.map((s) => <li key={s}>{s}</li>)}</ul>
    </PageShell>
  );
}
