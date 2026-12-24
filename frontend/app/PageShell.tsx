import "./grepurpl.css";
import Link from "next/link";
import { Logo } from "./Logo";

export default function PageShell({ children }: { children: React.ReactNode }) {
  return (
    <div className="gp">
      <div className="ribbon">Internal preview: grepurpl has not launched yet.</div>
      <nav className="nav">
        <Link className="logo" href="/"><Logo />grepurpl</Link>
        <Link href="/pricing">Pricing</Link><Link href="/docs">Docs</Link><Link href="/evals">Evals</Link><Link href="/benchmarks">Benchmarks</Link>
        <span className="sp" />
        <Link className="pill" href="/login">sign in</Link>
      </nav>
      <main className="page">{children}</main>
      <footer className="gf"><div className="fgrid">
        <div><h4>Compare</h4><Link href="/compare/snyk">grepurpl vs Snyk</Link><Link href="/compare/semgrep">grepurpl vs Semgrep</Link></div>
        <div><h4>Learn</h4><Link href="/docs">Docs</Link><Link href="/evals">Evals</Link><Link href="/benchmarks">Benchmarks</Link></div>
      </div><p style={{ marginTop: 40, fontSize: 12 }}>Built by grepurpl Software company. 2026 All rights reserved.</p></footer>
    </div>
  );
}
