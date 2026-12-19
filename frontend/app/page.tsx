"use client";

import Link from "next/link";
import { useState } from "react";
import { ArrowRight, Check, ChevronDown, Github, ShieldCheck, ScanSearch, GitPullRequest, LockKeyhole, FileSearch, Menu, X } from "lucide-react";

const steps = [
  ["01", "Connect a repository", "Start with a public GitHub URL. Private access requires explicit authorization."],
  ["02", "Inspect security posture", "Run deterministic checks and collect findings with file-level context."],
  ["03", "Review the evidence", "Keep confirmed issues separate from suspected and indeterminate results."],
  ["04", "Retest the fix", "Verify a proposed change before reporting a vulnerability as remediated."],
];
const faqs = [
  ["Does a static scan execute repository code?", "No. Static analysis inspects repository contents without running project code. Dynamic validation is separate, explicitly authorized, and must run in an isolated environment."],
  ["Are all findings confirmed vulnerabilities?", "No. Cerbere distinguishes confirmed, suspected, not confirmed, and indeterminate results. A scanner alert alone is not proof of exploitability."],
  ["Will Cerbere merge a pull request automatically?", "No. Remediation is proposed for review. The repository owner decides whether and when to merge."],
  ["Can I scan a private repository?", "Private repository access requires an authenticated GitHub integration with narrowly scoped permissions. That integration is not enabled in this preview."],
];

export default function HomePage() {
  const [repo, setRepo] = useState("");
  const [error, setError] = useState("");
  const [menuOpen, setMenuOpen] = useState(false);
  function submitScan(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const match = repo.trim().match(/^https?:\/\/github\.com\/([\w.-]+)\/([\w.-]+)\/?$/i);
    if (!match) { setError("Enter a public GitHub repository URL, e.g. https://github.com/owner/repo"); return; }
    setError("The scan endpoint is not connected yet. The audit engine and API are being integrated.");
  }
  return <main>
    <header className="topbar"><div className="container nav-inner">
      <Link href="/" className="brand"><span className="brand-mark"><ShieldCheck size={19}/></span><span>CERBERE <i>FLOW</i></span></Link>
      <button className="mobile-menu" onClick={()=>setMenuOpen(!menuOpen)} aria-label="Toggle navigation">{menuOpen?<X/>:<Menu/>}</button>
      <nav className={menuOpen?"nav-links open":"nav-links"}><a href="#how">How it works</a><a href="#platform">Platform</a><a href="#trust">Trust & safety</a><a href="#faq">FAQ</a></nav>
      <div className="nav-actions"><Link href="/dashboard" className="text-link">Dashboard preview</Link><a href="#scan" className="button button-dark">Get started <ArrowRight size={15}/></a></div>
    </div></header>
    <section className="hero"><div className="hero-grid"/><div className="container hero-content">
      <div className="eyebrow"><span className="pulse"/> APPLICATION SECURITY · EVIDENCE FIRST</div>
      <h1>Know what is vulnerable.<br/><span>Prove what is fixed.</span></h1>
      <p className="hero-copy">Security findings are only the beginning. Cerbere helps teams inspect risk, understand evidence, and verify remediation without surrendering control of their code.</p>
      <form className="scan-form" id="scan" onSubmit={submitScan}><Github size={20}/><input aria-label="GitHub repository URL" placeholder="https://github.com/owner/repository" value={repo} onChange={e=>{setRepo(e.target.value);setError("");}}/><button className="button button-dark" type="submit">Check repository <ArrowRight size={16}/></button></form>
      {error?<p className="form-error" role="alert">{error}</p>:<p className="form-hint">Public repository URL · No GitHub permissions requested by this form</p>}
      <div className="hero-proof"><span><Check size={14}/> Static analysis does not execute your code</span><span><Check size={14}/> You control every proposed change</span></div>
      <div className="preview-window"><div className="preview-bar"><div className="window-dots"><b/><b/><b/></div><span>app.cerbere.dev / overview</span><span className="preview-tag">PRODUCT PREVIEW</span></div>
        <div className="preview-body"><aside className="preview-side"><div className="mini-brand"><ShieldCheck size={15}/> CERBERE</div>{["Overview","Repositories","Findings","Fixes & PRs","Scans & Audits","Reports"].map((x,i)=><div key={x} className={i===0?"mini-nav active":"mini-nav"}>{x}</div>)}</aside>
          <div className="preview-main"><div className="preview-heading"><div><small>WORKSPACE / OVERVIEW</small><h3>Security overview</h3></div><span className="demo-chip">ILLUSTRATIVE UI</span></div>
            <div className="preview-stats"><div><small>POSTURE SCORE</small><strong>—<em>/100</em></strong><span>Awaiting first audit</span></div><div><small>OPEN FINDINGS</small><strong>—</strong><span>Not yet assessed</span></div><div><small>VERIFIED FIXES</small><strong>—</strong><span>No retests yet</span></div></div>
            <div className="preview-lower"><div className="preview-panel"><b>Risk by category</b><div className="empty-bars"><i/><i/><i/><i/></div><small>Results appear after a repository scan.</small></div><div className="preview-panel"><b>Verification activity</b><div className="empty-state"><ShieldCheck size={22}/>No verification runs yet</div></div></div>
          </div>
        </div>
      </div><p className="preview-caption">Workspace preview. No sample score or security findings are presented as real results.</p>
    </div></section>
    <section className="section" id="how"><div className="container"><div className="section-heading"><span className="eyebrow">HOW IT WORKS</span><h2>From repository to verified remediation.</h2><p>A clear workflow with evidence at every step.</p></div><div className="steps">{steps.map(([n,t,d])=><article className="step-card" key={n}><span>{n}</span><h3>{t}</h3><p>{d}</p></article>)}</div></div></section>
    <section className="section section-soft" id="platform"><div className="container"><div className="section-heading"><span className="eyebrow">THE PLATFORM</span><h2>Security work you can explain.</h2><p>Less noise. Clearer decisions. Verifiable outcomes.</p></div><div className="feature-grid">
      {[{I:ScanSearch,t:"Audit the code",d:"Run focused security checks against source code and dependencies."},{I:FileSearch,t:"Understand evidence",d:"See what was detected, where it lives, and how confident the result is."},{I:GitPullRequest,t:"Review a proposed fix",d:"Keep remediation in a pull request your team can inspect and control."},{I:ShieldCheck,t:"Verify the result",d:"Retest a change before calling a finding fixed."}].map(({I,t,d})=><article className="feature-card" key={t}><div className="feature-icon"><I size={20}/></div><h3>{t}</h3><p>{d}</p></article>)}
    </div></div></section>
    <section className="section" id="trust"><div className="container trust-layout"><div><span className="eyebrow">BUILT WITH GUARDRAILS</span><h2>Security tooling should not create a new security problem.</h2><p className="muted">Cerbere is being built around least privilege, explicit authorization, and conservative evidence handling.</p></div><div className="trust-list">
      <div><LockKeyhole/><span><b>Scoped access</b><p>Repository access should be limited to what an audit needs.</p></span></div><div><ShieldCheck/><span><b>Safe by default</b><p>Static scanners inspect files; customer code is not executed during static analysis.</p></span></div><div><GitPullRequest/><span><b>Human approval</b><p>Proposed fixes remain pull requests. Nothing is merged automatically.</p></span></div><div><FileSearch/><span><b>Honest findings</b><p>Uncertain validation is never presented as proof that a project is safe.</p></span></div>
    </div></div></section>
    <section className="section section-soft" id="faq"><div className="container faq-wrap"><div className="section-heading"><span className="eyebrow">FAQ</span><h2>Questions, answered.</h2></div><div className="faq-list">{faqs.map(([q,a])=><details key={q}><summary>{q}<ChevronDown size={17}/></summary><p>{a}</p></details>)}</div></div></section>
    <section className="closing"><div className="container closing-inner"><div><span className="eyebrow">CERBERE FLOW</span><h2>Make security decisions<br/>with evidence.</h2><p>Start with the repository. Keep control of every change.</p></div><Link href="/dashboard" className="button button-light">Explore dashboard preview <ArrowRight size={16}/></Link></div></section>
    <footer className="footer"><div className="container footer-inner"><Link href="/" className="brand"><span className="brand-mark"><ShieldCheck size={17}/></span><span>CERBERE <i>FLOW</i></span></Link><span>© {new Date().getFullYear()} Cerbere Flow. Built for verifiable security.</span><a href="#trust">Security principles</a></div></footer>
  </main>;
}
