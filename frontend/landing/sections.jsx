'use client';
import { useEffect, useRef, useState } from 'react';
import PixelCard from './rb/PixelCard';
import AgentRelay from './rb/AgentRelay';
import Reveal from './rb/AnimatedContent';
const red = '/landing/red.webp';
const blue = '/landing/blue.webp';
const green = '/landing/green.webp';
const yellow = '/landing/yellow.webp';

const Win = ({ title, badge, children }) => (
  <div className="win"><div className="bar"><i /><i /><i /><span>{title}</span>{badge && <em>{badge}</em>}</div>{children}</div>
);
// Chaque ligne : texte, ou [classe, texte]
const Code = ({ lines }) => (
  <pre className="code">{lines.map((l, i) => { const [c, t] = Array.isArray(l) ? l : ['', l]; return <span key={i} className={c}>{t || ' '}</span>; })}</pre>
);

const TEAM = [
  { id: 'red', img: red, name: 'Red', task: 'The attacker', color: '#ff6b74', out: 'Where to look first', sub: 'Priority list', next: 'sandboxed exploit validation' },
  { id: 'blue', img: blue, name: 'Blue', task: 'The defender', color: '#6ea0ff', out: 'New vs fixed', sub: 'Regression report', next: 'alert routing' },
  { id: 'green', img: green, name: 'Green', task: 'The fixer', color: '#5fd693', out: 'Upgrade plan', sub: 'With proof', next: 'code patches' },
  { id: 'yellow', img: yellow, name: 'Yellow', task: 'The coordinator', color: '#ffcc4d', out: 'Scheduled report', sub: 'Always running', next: 'Slack and Teams alerts' },
];

function Team() {
  const [i, setI] = useState(0);
  const [held, setHeld] = useState(false);
  useEffect(() => {
    if (held || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    const t = setInterval(() => setI(v => (v + 1) % TEAM.length), 3200);
    return () => clearInterval(t);
  }, [held]);
  const pick = id => setI(TEAM.findIndex(a => a.id === id));
  const agent = TEAM[i];
  return (
    <div className="flow" style={{ '--c': agent.color }} onPointerEnter={() => setHeld(true)} onPointerLeave={() => setHeld(false)} onFocus={() => setHeld(true)}>
      <div className="flip"><AgentRelay reverse label="" width={340} spacing={22} value={agent.id} onChange={pick}
        agents={TEAM.map(a => ({ ...a, icon: <img src={a.img} alt="" /> }))} /></div>
      <div className="repo">
        <div className="tag">source code</div>
        <b>your-org / app</b>
        <Code lines={['api/auth.py', 'web/query.ts', ['hl', 'requirements.txt'], 'config/settings.py', 'package.json']} />
        <small>read, never executed</small>
      </div>
      <AgentRelay label="" width={340} spacing={22} value={agent.id} onChange={pick}
        agents={TEAM.map(a => ({ id: a.id, name: a.out, task: a.sub, color: a.color, icon: <span>✓</span> }))} />
      <p className="coming">{agent.name}, coming next: {agent.next}</p>
    </div>
  );
}

const PLANS = [
  ['Free', '$0', 'Secure your first projects.', ['5 scans and 5 fixes a day', 'Public repos without an account', 'Account for private repos and .zip', 'Security dashboard', 'Git connection and PRs, with quotas', 'Detailed results, limited history']],
  ['Pro', '$15', 'Automate security on your own projects.', ['Everything in Free, higher quotas', 'Private repos and .zip', 'Automated pull requests', 'Daily re-finding', 'Auto-remediation within your permissions', 'Fix history and notifications']],
  ['Team', '$95', 'Centralize security for the whole team.', ['Everything in Pro', 'Members, roles and permissions', 'Shared repos and pooled quotas', 'Concurrent analyses', 'Central dashboard and activity log']],
  ['Enterprise', '$500+', 'Run it in your own infrastructure.', ['Everything in Team', 'On-premise or private cloud', 'Dedicated parallel workers', 'Custom policies and workflows', 'Data retention and location control', 'Priority support and onboarding']],
];

const FAQ = [
  ['Does grepurpl run my code?', 'No. Repository files, manifests and archives are treated as untrusted input and only read. Build scripts, package hooks and tests are never executed during static analysis.'],
  ['What exactly does it detect?', 'Code patterns in selected Python, JavaScript and TypeScript through local Semgrep rules, vulnerable dependencies through Trivy, and committed secrets through Gitleaks. Coverage is listed in each report.'],
  ['Does a finding mean my app is exploitable?', 'Not necessarily. A static finding is a signal with evidence attached: scanner, commit, file, line and fingerprint. Dynamic validation is still experimental and does not confirm customer findings.'],
  ['Can grepurpl fix my code?', 'Today it updates supported pinned Python dependencies, re-audits the result and can open a draft pull request for you to review. It is not a general code repair agent yet.'],
  ['How do you know a fix worked?', 'The same checks run on the code before and after. You get what was resolved, what remains and what was introduced. If rules, engines or coverage differ, no comparison is produced.'],
  ['What happens to secrets found in my repo?', 'Their values are redacted and discarded. They are not stored in the findings. You should still rotate any secret that reached your history.'],
  ['Does my code leave my machine?', 'With the command line or the local MCP server, local folders stay on your machine. With a hosted scan, the source has to be sent to the service to be analyzed.'],
  ['Does a clean report mean I am secure?', 'No. It means the completed checks reported nothing. Missing or stale vulnerability data counts as a failed check, never as a clean result.'],
  ['Which coding agents can use it?', 'Setup is documented for Claude Code, Cursor and Codex through the MCP server. Other clients that support local MCP servers should connect the same way.'],
];

export function Pricing() {
  const [yearly, setYearly] = useState(false);
  const [asked, setAsked] = useState('');
  const dialog = useRef(null);
  const ask = what => { if (what === 'Start for free') return location.assign('/login'); setAsked(what); dialog.current.showModal(); };
  return (
    <section id="plans" className="mid">
      <h2>Detect, fix, verify. Start at $0.</h2>
      <p>Provisional pricing. grepurpl is in preview, billing is not live, and some features are still being built.</p>
      <div className="toggle" role="group" aria-label="Billing period">
        <button aria-pressed={!yearly} onClick={() => setYearly(false)}>Monthly</button>
        <button aria-pressed={yearly} onClick={() => setYearly(true)}>Annual <em>Save 2 months</em></button>
      </div>
      <div className="prices">{PLANS.map(([n, price, pitch, list]) => {
        const month = Number(price.replace(/[$+]/g, ''));
        const shown = `$${(yearly ? month * 10 : month).toLocaleString('en-US')}${price.endsWith('+') ? '+' : ''}`;
        const cta = n === 'Free' ? 'Start for free' : n === 'Enterprise' ? 'Request a custom plan' : 'Try free for 14 days';
        return (
          <PixelCard key={n} className={n === 'Pro' ? 'best' : ''} colors={['#f6f0ff', '#d3a6e8', '#a95fc5']} glowColor="#a95fc5" opacity={0.4} fade={0.7} radius={20} noFocus intro={false}>
            <div className="plan">
              <h3>{n}</h3>
              <div className="price">{shown}<small>/{yearly && month ? 'year' : 'month'}</small></div>
              <div className="save">{yearly && month ? `You save $${(month * 2).toLocaleString('en-US')} a year` : '\u00a0'}</div>
              <p>{pitch}</p>
              <button className={n === 'Free' ? 'cta ghost' : 'cta'} onClick={() => ask(cta)}>{cta}</button>
              <ul>{list.map(x => <li key={x}>{x}</li>)}</ul>
            </div>
          </PixelCard>
        );
      })}</div>
      <Row><span className="have">Already have an account?</span><Login /></Row>
      <dialog ref={dialog}>
        <h3>Not open yet</h3>
        <p>“{asked}” will be available when grepurpl leaves internal preview. Today you can run audits from the open source repository.</p>
        <form method="dialog"><button className="login">Close</button> <a className="btn" href="https://github.com/christopherdikesa/grepurpl" target="_blank" rel="noreferrer">Open GitHub</a></form>
      </dialog>
    </section>
  );
}

const G = 'https://github.com/christopherdikesa/grepurpl';
const Go = ({ to, ghost, children }) => <a className={ghost ? 'go ghost' : 'go'} href={to} {...(to[0] === '#' ? {} : { target: '_blank', rel: 'noreferrer' })}>{children}</a>;
const Login = ({ children = 'Log in' }) => <button className="go ghost" onClick={() => dispatchEvent(new Event('gp-login'))}>{children}</button>;
const Row = ({ children }) => <div className="row">{children}</div>;

export default function Sections() {
  return (<>
    <Reveal><section className="duo">
      <div><h2>Your scanner sent 40 alerts. Which ones did your fix close?</h2>
        <p>An alert list leaves the hard questions to you. grepurpl attaches evidence to every finding, so you can answer them and check the answer later.</p><Row><Go to="#how">See how it works</Go><Go ghost to={`${G}#readme`}>Learn more</Go></Row></div>
      <Win title="report.json" badge="sample"><Code lines={['{', '  "rule": "dependency-vulnerability",', ['hl', '  "advisory": "CVE-2018-18074",'], '  "scanner": "trivy",', '  "revision": "9f2c1ab",', ['hl', '  "location": "requirements.txt:3",'], '  "fingerprint": "sha256:4be0…a91c",', '  "status": "open"', '}']} /></Win>
    </section></Reveal>

    <Reveal><section id="how" className="mid">
      <h2>From alert to pull request</h2>
      <ol className="pipe">{['inspect', 'record', 'patch', 're-scan', 'compare'].map(s => <li key={s}>{s}</li>)}</ol>
      <div className="pr">
        <Win title="fix(deps): upgrade requests and PyYAML" badge="Draft PR">
          <p className="meta"><b>grepurpl</b> wants to merge <kbd>grepurpl/fix-deps</kbd> into <kbd>main</kbd></p>
          <div className="file">requirements.txt <span className="p">+2</span> <span className="m">−2</span></div>
          <Code lines={[' flask==3.0.3', ['del', '-requests==2.19.1'], ['add', '+requests==2.32.4'], ['del', '-pyyaml==5.3'], ['add', '+pyyaml==6.0.2']]} />
          <ul className="checks"><li>Same checks re-run on the patched snapshot</li><li>2 findings resolved, 0 introduced</li><li className="wait">Waiting for your review</li></ul>
        </Win>
        <p className="hint">Illustration with sample data. Remediation covers pinned Python dependencies today.</p><Row><Go to="#top">Try it on your repo</Go><Go ghost to={`${G}/blob/main/docs/REMEDIATION.md`}>Learn more</Go></Row>
      </div>
    </section></Reveal>

    <Reveal><section id="team" className="mid">
      <h2>Meet your purple team</h2>
      <p>Four agents work from the same source code. Pick one to follow what it hands back.</p>
      <Team /><Row><Go to="#plans">Get your purple team</Go><Login /></Row>
    </section></Reveal>

    <Reveal><section className="duo">
      <div><h2>A number you can defend</h2>
        <p>Resolved findings divided by baseline findings, under identical checks. It tells you what your fix closed. It is not a security score.</p><Row><Go ghost to={`${G}/blob/main/docs/SCORING.md`}>Learn how it is measured</Go></Row>
        <div className="score"><strong>60%</strong><span>3 resolved<br />2 remaining<br />0 introduced</span></div></div>
      <Win title="terminal"><Code lines={[['dim', '$ cerbere-compare before.json after.json'], '{', '  "status": "partially_verified",', '  "baseline_findings": 5,', ['add', '  "resolved_findings": 3,'], ['hl', '  "remaining_findings": 2,'], '  "introduced_findings": 0,', '  "effectiveness_percent": 60.0', '}']} /></Win>
    </section></Reveal>

    <Reveal><section id="coverage" className="mid">
      <h2>What works today, and what is next</h2>
      <Win title="grepurpl coverage">
        <div className="cov">
          <Code lines={[['dim', '# available'], ['add', '✓ GitHub repo, pinned to a commit'], ['add', '✓ .zip and local folders'], ['add', '✓ Semgrep code rules'], ['add', '✓ Trivy dependency checks'], ['add', '✓ Gitleaks, secrets redacted'], ['add', '✓ Before / after comparison'], ['add', '✓ API, queue and worker']]} />
          <Code lines={[['dim', '# in progress'], '○ Dynamic validation (experimental)', '○ Production hardening of hosted app', '○ Code patches beyond dependencies', '○ Signed reports', '○ SBOM', '○ End-to-end provenance', '○ Billing']} />
        </div>
      </Win><Row><Go ghost to={`${G}/blob/main/docs/ROADMAP.md`}>Read the roadmap</Go></Row>
    </section></Reveal>

    <Reveal><section className="mid">
      <h2>It meets you where you work</h2>
      <div className="trio">{[
        ['Command line', 'Audit any public repo, archive or folder.', 'shell', ['$ cerbere-audit \\', '  https://github.com/you/app \\', '  --output report.json']],
        ['Pull requests', 'A reusable workflow fails the check on findings.', 'security.yml', ['jobs:', '  grepurpl:', '    uses: christopherdikesa/grepurpl/', '      .github/workflows/', '      grepurpl-security.yml@main']],
        ['Coding agent', 'Ask your agent to audit and compare over MCP.', 'shell', ['$ claude mcp add grepurpl \\', '    -- grepurpl-mcp']],
      ].map(([t, d, f, l]) => <div key={t}><h3>{t}</h3><p>{d}</p><Win title={f}><Code lines={l} /></Win><Row><Go ghost to={G + ({ 'Command line': '#quick-start', 'Pull requests': '/blob/main/docs/GITHUB-ACTION.md', 'Coding agent': '/blob/main/src/cerbere_flow/mcp_server.py' })[t]}>Learn more</Go></Row></div>)}</div>
    </section></Reveal>

    <Reveal><Pricing /></Reveal>

    <Reveal><section id="faq" className="duo faqs">
      <div><h2>Questions people ask first</h2><p>Straight answers, including the limits.</p><Row><Go ghost to={`${G}/tree/main/docs`}>Read the docs</Go></Row></div>
      <div>{FAQ.map(([q, a], i) => <details key={q} name="faq" open={i === 0}><summary>{q}</summary><p>{a}</p></details>)}</div>
    </section></Reveal>
  </>);
}
