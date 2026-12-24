import "./grepurpl.css";
import Image from "next/image";
import Link from "next/link";
import ScanBox from "./ScanBox";
import { Logo } from "./Logo";

const steps = [
  ["01", "Connect", "Connect your GitHub repository or upload your code."],
  ["02", "Analyze", "Map your application and identify potential security weaknesses."],
  ["03", "Review", "Inspect findings, evidence, scan scope and limitations."],
  ["04", "Verify", "Compare before-and-after scans and identify remaining findings or regressions."],
];
const flow = [
  ["REPOSITORY CONTEXT", ["Technology and dependency inventory", "Entry-point discovery", "Sensitive-component mapping", "Per-language rule coverage"]],
  ["STATIC SECURITY ANALYSIS", ["Semgrep source-code rules", "Trivy dependency vulnerabilities", "Gitleaks secret detection", "Traceable finding evidence"]],
  ["REMEDIATION SUPPORT", ["Pinned Python dependency updates", "Reviewable patch output", "Re-audit supported changes", "Draft PRs for supported updates"]],
  ["BEFORE / AFTER VERIFICATION", ["Compare the same rule pack", "Require successful engines", "Track remaining findings", "Flag newly introduced findings"]],
] as const;
const faq = [
  ["What is grepurpl?", "grepurpl performs static security assessments with source-code, dependency and secret scanning, then compares before-and-after reports to measure remediation progress."],
  ["How does grepurpl analyze my code?", "It reads submitted source without executing it and combines configured Semgrep rules, Trivy dependency scanning and Gitleaks secret detection. Reports include evidence, language coverage and limitations."],
  ["Does grepurpl perform dynamic exploit validation?", "No. The current assessment is static-only. It does not execute submitted code or prove that a finding is exploitable."],
  ["What remediation does grepurpl support today?", "The fixer supports a limited set of pinned Python dependency upgrades in requirements files. It re-audits the proposed change; supported GitHub workflows can open a draft pull request. It is not a general code auto-fixer."],
  ["What does before-and-after verification mean?", "It compares findings from the same rule pack and engine versions. A result is fully verified only when all baseline findings disappear and no new findings appear. Partial fixes and regressions have separate statuses. This is not exploit regression testing."],
];
const cols: [string, string[]][] = [
  ["Product", ["Enterprise", "Pricing", "Docs", "Zapier", "Status", "View status"]],
  ["Resources", ["Repository", "Content Library", "What is grepurpl?", "Vulnerability checklist", "Benchmarks", "Reports", "grepurpl vs Snyk", "grepurpl vs Semgrep", "For Startup and solo founder"]],
  ["Support", ["Contact us", "Security", "Privacy Policy", "DPA", "Terms of Service", "Report Bugs", "AI EU act"]],
  ["Company", ["Examples", "Careers", "Blog", "Changelog", "Case Studies", "Brand"]],
];

const LINKS: Record<string, string> = {
  Pricing: "/pricing", Docs: "/docs", Benchmarks: "/benchmarks", Reports: "/evals",
  "grepurpl vs Snyk": "/compare/snyk", "grepurpl vs Semgrep": "/compare/semgrep",
};

export default function Home() {
  return (
    <div className="gp">
      <div className="ribbon">Internal preview: grepurpl has not launched yet. This page shows where the product is going.</div>
      <nav className="nav">
        <span className="logo"><Logo />grepurpl</span>
        <Link href="/pricing">Pricing</Link><Link href="/docs">Docs</Link><Link href="/evals">Evals</Link><Link href="/benchmarks">Benchmarks</Link><Link href="/dashboard">Agents</Link>
        <span className="sp" />
        <Link className="pill" href="/login">sign in</Link>
      </nav>

      <header className="hero dots">
        <h1>Know what is vulnerable. Prove what is fixed.</h1>
        <p>Paste a public GitHub repository URL. Get a static security assessment with evidence, dependency and secret findings, and explicit coverage limitations.</p>
        <small>Free instant audit for public repos · No credit card · No signup required</small>
        <ScanBox />
        <Link className="under" href="/login">Or sign in to upload a ZIP of your source code.</Link>
        <div className="mascots">{["red", "blue", "green", "yellow"].map((k) => <Image key={k} src={`/images/agents/${k}.png`} alt={`${k} team agent`} width={150} height={200} className="mascot-img" />)}</div>
      </header>

      <section className="sec">
        <h2>From code to confidence.</h2>
        <p>See the security signals in your source. grepurpl combines static code analysis, dependency scanning and secret detection, then compares reports to show which findings disappeared, remain or were introduced. Static results are not proof of exploitability or overall security.</p>
        <div className="app-bar"><span>app.grepurpl.com</span><Link className="pill" href="/login">sign in</Link></div>
        <Image className="shot" src="/images/dashboard-preview.jpg" alt="grepurpl security overview" width={1264} height={676} />
      </section>
      <div className="hatch" />

      <section className="sec">
        <h2>From vulnerable to verified.</h2>
        <p>Connect. Analyze. Review. Verify. grepurpl records source scope, findings, evidence and limitations, then compares before-and-after scans. It does not perform dynamic exploit validation or guarantee that a repository is secure.</p>
        <div className="steps">{steps.map(([n, t, d], i) => (
          <div className="step" key={n}><div className={`thumb ${i < 2 ? "l" : ""}`} /><b>{n}. {t}</b><p>{d}</p></div>
        ))}</div>
      </section>
      <div className="hatch" />

      <div className="darkband">
        <section className="sec">
          <h2>Stop collecting alerts. Start closing security gaps.</h2>
          <p>grepurpl connects detection to a repeatable before-and-after workflow. It records the rule pack, engine versions, evidence and coverage limitations. A clean static scan is not proof that software is secure.</p>
          <p>The difference is the workflow.</p>
          <div className="flow">{flow.map(([t, items], i) => (
            <div key={t} style={{ display: "contents" }}>
              <div className="fc"><span className="n">{String(i + 1).padStart(2, "0")}</span><h3>{t}</h3><ul>{items.map((x) => <li key={x}>{x}</li>)}</ul></div>
              {i < 3 && <span className="arrow">→</span>}
            </div>))}</div>
          <p style={{ textAlign: "center", fontSize: 10 }}>CONTINUOUS SECURITY FEEDBACK LOOP</p>
          <p>grepurpl helps teams review static findings, apply supported dependency updates, and check whether a change removed existing signals without introducing new ones.</p>
          <div className="agents">Plugs directly into the coding agents you already use.<Link className="btn" href="/docs#mcp">Learn more</Link><Link className="btn" href="/docs">Read Docs</Link></div>
        </section>
        <section className="sec" style={{ paddingTop: 0 }}>
          <p><b className="display">grepurpl in the loop</b> — No scanner catches everything. grepurpl combines configured static source rules, dependency vulnerability checks and secret detection. Coverage varies by language and enabled engine. <Link className="under" href="#">Learn more</Link></p>
        </section>
        <section className="faq">
          <h2>FAQ</h2>
          {faq.map(([q, a]) => <details key={q}><summary>{q}</summary><p>{a}</p></details>)}
          <p style={{ textAlign: "center", marginTop: 40, fontSize: 12 }}>Still have questions? Let&apos;s talk security. <Link className="btn" href="#">Talk to us</Link></p>
        </section>
      </div>

      <section className="cta">
        <Logo size={120} /><h2>Secure your code.<br />Keep it flowing.</h2>
        <div><Link className="tag" href="/login">Get Started</Link><br /><Link className="tag" href="/pricing">View Pricing</Link></div>
      </section>

      <footer className="gf">
        <div className="fgrid">{cols.map(([h, links]) => <div key={h}><h4>{h}</h4>{links.map((l) => <Link key={l} href={LINKS[l] ?? "#"}>{l}</Link>)}</div>)}</div>
        <p style={{ marginTop: 50, fontSize: 14 }}>Built by grepurpl Software company.<br /><small>2026 All rights reserved.</small></p>
      </footer>
    </div>
  );
}
