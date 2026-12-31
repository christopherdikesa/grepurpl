'use client';
import { useEffect, useRef, useState } from 'react';
import { api } from '@/lib/api';
import { clearScan, loadScan, saveScan } from '@/lib/publicScan';
import { Attachment01Icon } from '@hugeicons/core-free-icons';
import GradientASCII from './rb/GradientASCII';
import GooeyNav from './rb/GooeyNav';
import PromptBar from './rb/PromptBar';
import ScrambledText from './rb/ScrambledText';
import TextType from './rb/TextType';
import Reveal from './rb/AnimatedContent';
import LaserFlow from './rb/LaserFlow';
import ThoughtLine from './rb/ThoughtLine';
const icon = '/landing/icon.png';
const word = '/landing/word.png';
const dash = '/landing/dashboard.webp';
const wordbig = '/landing/wordbig.webp';
import LogoLoop from './rb/LogoLoop';
const claudecode = '/landing/claudecode-color.svg';
const codex = '/landing/codex-color.svg';
const antigravity = '/landing/antigravity-color.svg';
const openclaw = '/landing/openclaw-color.svg';
const geminicli = '/landing/geminicli-color.svg';
const kiro = '/landing/kiro-color.svg';
const CursorIcon = () => <svg aria-hidden="true" viewBox="0 0 24 24" width="1em" height="1em" fill="currentColor" style={{ flex: 'none' }}><path d="M22.106 5.68L12.5.135a.998.998 0 00-.998 0L1.893 5.68a.84.84 0 00-.419.726v11.186c0 .3.16.577.42.727l9.607 5.547a.999.999 0 00.998 0l9.608-5.547a.84.84 0 00.42-.727V6.407a.84.84 0 00-.42-.726zm-.603 1.176L12.228 22.92c-.063.108-.228.064-.228-.061V12.34a.59.59 0 00-.295-.51l-9.11-5.26c-.107-.062-.063-.228.062-.228h18.55c.264 0 .428.286.296.514z" /></svg>;
const CopilotIcon = () => <svg aria-hidden="true" viewBox="0 0 24 24" width="1em" height="1em" fill="currentColor" style={{ flex: 'none' }}><path d="M19.245 5.364c1.322 1.36 1.877 3.216 2.11 5.817.622 0 1.2.135 1.592.654l.73.964c.21.278.323.61.323.955v2.62c0 .339-.173.669-.453.868C20.239 19.602 16.157 21.5 12 21.5c-4.6 0-9.205-2.583-11.547-4.258-.28-.2-.452-.53-.453-.868v-2.62c0-.345.113-.679.321-.956l.73-.963c.392-.517.974-.654 1.593-.654l.029-.297c.25-2.446.81-4.213 2.082-5.52 2.461-2.54 5.71-2.851 7.146-2.864h.198c1.436.013 4.685.323 7.146 2.864zm-7.244 4.328c-.284 0-.613.016-.962.05-.123.447-.305.85-.57 1.108-1.05 1.023-2.316 1.18-2.994 1.18-.638 0-1.306-.13-1.851-.464-.516.165-1.012.403-1.044.996a65.882 65.882 0 00-.063 2.884l-.002.48c-.002.563-.005 1.126-.013 1.69.002.326.204.63.51.765 2.482 1.102 4.83 1.657 6.99 1.657 2.156 0 4.504-.555 6.985-1.657a.854.854 0 00.51-.766c.03-1.682.006-3.372-.076-5.053-.031-.596-.528-.83-1.046-.996-.546.333-1.212.464-1.85.464-.677 0-1.942-.157-2.993-1.18-.266-.258-.447-.661-.57-1.108-.32-.032-.64-.049-.96-.05zm-2.525 4.013c.539 0 .976.426.976.95v1.753c0 .525-.437.95-.976.95a.964.964 0 01-.976-.95v-1.752c0-.525.437-.951.976-.951zm5 0c.539 0 .976.426.976.95v1.753c0 .525-.437.95-.976.95a.964.964 0 01-.976-.95v-1.752c0-.525-.437-.951.976-.951zM7.635 5.087c-1.05.102-1.935.438-2.385.906-.975 1.037-.765 3.668-.21 4.224.405.394 1.17.657 1.995.657h.09c.649-.013 1.785-.176 2.73-1.11.435-.41.705-1.433.675-2.47-.03-.834-.27-1.52-.63-1.813-.39-.336-1.275-.482-2.265-.394zm6.465.394c-.36.292-.6.98-.63 1.813-.03 1.037.24 2.06.675 2.47.968.957 2.136 1.104 2.776 1.11h.044c.825 0 1.59-.263 1.995-.657.555-.556.765-3.187-.21-4.224-.45-.468-1.335-.804-2.385-.906-.99-.088-1.875.058-2.265.394zM12 7.615c-.24 0-.525.015-.84.044.03.16.045.336.06.526l-.001.159a2.94 2.94 0 01-.014.25c.225-.022.425-.027.612-.028h.366c.187 0 .387.006.612.028-.015-.146-.015-.277-.015-.409.015-.19.03-.365.06-.526a9.29 9.29 0 00-.84-.044z" /></svg>;
const WindsurfIcon = () => <svg aria-hidden="true" viewBox="0 0 24 24" width="1em" height="1em" fill="currentColor" style={{ flex: 'none' }}><path d="M23.78 5.004h-.228a2.187 2.187 0 00-2.18 2.196v4.912c0 .98-.804 1.775-1.76 1.775a1.818 1.818 0 01-1.472-.773L13.168 5.95a2.197 2.197 0 00-1.81-.95c-1.134 0-2.154.972-2.154 2.173v4.94c0 .98-.797 1.775-1.76 1.775-.57 0-1.136-.289-1.472-.773L.408 5.098C.282 4.918 0 5.007 0 5.228v4.284c0 .216.066.426.188.604l5.475 7.889c.324.466.8.812 1.351.938 1.377.316 2.645-.754 2.645-2.117V11.89c0-.98.787-1.775 1.76-1.775h.002c.586 0 1.135.288 1.472.773l4.972 7.163a2.15 2.15 0 001.81.95c1.158 0 2.151-.973 2.151-2.173v-4.939c0-.98.787-1.775 1.76-1.775h.194c.122 0 .22-.1.22-.222V5.225a.221.221 0 00-.22-.222z" /></svg>;
const ClineIcon = () => <svg aria-hidden="true" viewBox="0 0 24 24" width="1em" height="1em" fill="currentColor" style={{ flex: 'none' }}><path d="M17.035 3.991c2.75 0 4.98 2.24 4.98 5.003v1.667l1.45 2.896a1.01 1.01 0 01-.002.909l-1.448 2.864v1.668c0 2.762-2.23 5.002-4.98 5.002H7.074c-2.751 0-4.98-2.24-4.98-5.002V17.33l-1.48-2.855a1.01 1.01 0 01-.003-.927l1.482-2.887V8.994c0-2.763 2.23-5.003 4.98-5.003h9.962zM8.265 9.6a2.274 2.274 0 00-2.274 2.274v4.042a2.274 2.274 0 004.547 0v-4.042A2.274 2.274 0 008.265 9.6zm7.326 0a2.274 2.274 0 00-2.274 2.274v4.042a2.274 2.274 0 104.548 0v-4.042A2.274 2.274 0 0015.59 9.6z" /><path d="M12.054 5.558a2.779 2.779 0 100-5.558 2.779 2.779 0 000 5.558z" /></svg>;
const OpenCodeIcon = () => <svg aria-hidden="true" viewBox="0 0 24 24" width="1em" height="1em" fill="currentColor" style={{ flex: 'none' }}><path d="M16 6H8v12h8V6zm4 16H4V2h16v20z" /></svg>;
import Sections from './sections';
import './style.css';
import './sections.css';

const REPO = 'https://github.com/christopherdikesa/grepurpl';
const NAV = [['How it works', '#how'], ['Plans', '#plans'], ['FAQ', '#faq']].map(([label, href]) => ({ label, href }));
const STEPS = ['Pin the snapshot to a commit', 'Run Semgrep rules', 'Check dependencies with Trivy', 'Look for secrets with Gitleaks', 'Fingerprint each finding'];

function Scan() {
  const [scan, setScan] = useState(null);
  const [message, setMessage] = useState('');
  const [slow, setSlow] = useState(false);
  const [restored, setRestored] = useState('');
  const timer = useRef();
  const run = useRef(0);
  const stop = () => { run.current += 1; clearTimeout(timer.current); setSlow(false); };
  // Polls until the scan ends, more slowly once it has been running for a while.
  const follow = id => {
    const mine = ++run.current;
    let tries = 0;
    const poll = async () => {
      const p = await api(`/v1/public/scans/${id}`, {}, false);
      if (mine !== run.current) return;
      if (p.status === 404) { clearScan(); return setScan(null); }
      if (p.data) setScan({ ...p.data, id });
      if (['completed', 'failed'].includes(p.data?.status)) return setSlow(false);
      if (++tries > 60) setSlow(true);
      timer.current = setTimeout(poll, tries > 60 ? 10000 : 3000);
    };
    void poll();
  };
  useEffect(() => {
    // Resume the scan this visitor started before a refresh.
    const resume = setTimeout(() => {
      const saved = loadScan();
      if (!saved) return;
      setRestored(saved.url);
      setScan({ id: saved.id, status: 'queued' });
      follow(saved.id);
    }, 0);
    // Ctrl/Cmd+Shift+R means "start over".
    const reset = e => { if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'r') clearScan(); };
    addEventListener('keydown', reset);
    return () => { clearTimeout(resume); removeEventListener('keydown', reset); stop(); };
  }, []);
  const send = async (text, { attachments }) => {
    stop(); setScan(null);
    if (attachments.length) return setMessage('Use the attach button to choose your .zip');
    if (!/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+?(\.git)?\/?$/.test(text)) return setMessage('Paste a public repository URL like https://github.com/owner/repo');
    clearScan();
    setMessage(''); setScan({ status: 'queued' });
    const mine = run.current;
    const r = await api('/v1/public/scans', { method: 'POST', body: JSON.stringify({ repository_url: text }) }, false);
    if (!r.ok || !r.data) {
      if (mine !== run.current) return;
      setScan(null);
      return setMessage(r.status === 429 ? 'Scan limit reached. Try again later, or sign in.' : r.status === 0 ? 'We can’t reach the scanner right now. Try again in a minute.' : 'We couldn’t start that scan. Check the URL and try again.');
    }
    const id = r.data.scan_id;
    saveScan({ id, url: text });
    if (mine !== run.current) return;
    setScan({ id, status: 'queued' });
    follow(id);
  };
  const file = useRef(null);
  const pickZip = () => file.current.click();
  const sendZip = async e => {
    const zip = e.target.files?.[0]; e.target.value = '';
    if (!zip) return;
    if (zip.size > 10_000_000) return setMessage('zip');
    stop(); clearScan(); setMessage(''); setScan({ status: 'queued' });
    const r = await api('/v1/public/scans/zip', { method: 'POST', body: zip, headers: { 'Content-Type': 'application/zip' } }, false);
    if (!r.ok || !r.data) { setScan(null); return setMessage(r.status === 429 ? 'Scan limit reached. Try again later, or sign in.' : 'We couldn’t start that scan. Check the file and try again.'); }
    saveScan({ id: r.data.scan_id, url: zip.name });
    setScan({ id: r.data.scan_id, status: 'queued' });
    follow(r.data.scan_id);
  };
  const busy = scan && !['completed', 'failed'].includes(scan.status);
  const steps = ['Scan queued', 'Reading the repository', 'Report ready'];
  const at = !scan ? 0 : scan.status === 'queued' ? 1 : busy ? 2 : 3;
  return (
    <div className="scan">
      <PromptBar key={restored} keepDraft initialDraft={restored} placeholder="Paste a public GitHub repo link" width={620} busy={Boolean(busy)} onSend={send}
        onStop={() => { stop(); clearScan(); setScan(null); }} onAttach={pickZip}
        sources={[{ key: 'zip', name: 'Upload a .zip', description: 'Up to 10 MB without an account', icon: Attachment01Icon, attach: true }]}
        commands={[]} models={[]} efforts={[]} background="#17111d" menuBackground="#17111d" sparkColor="#a95fc5" />
      <input ref={file} type="file" accept=".zip" hidden onChange={sendZip} />
      {message && <p className="err" role="alert">{message === 'zip' ? <a href="/login">Sign in to upload more than 10 MB</a> : message}</p>}
      {slow && <p className="slow" role="status">This scan is taking longer than usual. Sign in to follow it. <a className="btn" href={`/login?claim=${scan?.id}`}>Sign in</a></p>}
      {scan && <div className="trace">
        <ThoughtLine working={Boolean(busy)} steps={steps.slice(0, at)} label="Scanning…" doneLabel={scan.status === 'failed' ? 'Scan failed after' : 'Scanned in'} collapseOnSettle={false} fontSize={15} />
        {scan.status === 'failed' && <p>We couldn’t scan that repo: {scan.error ?? 'unknown error'}</p>}
        {scan.status === 'completed' && <div className="result">
          <p><b>{scan.repository}</b>: {scan.finding_total} finding(s){Object.entries(scan.finding_counts ?? {}).filter(([, n]) => n).map(([k, n]) => `, ${n} ${k}`)}</p>
          {(scan.preview ?? []).map((f, i) => <details key={i}>
            <summary>{f.severity}: {f.rule} in {f.file}</summary>
            {f.guidance ? <><p>{f.guidance.why_it_matters}</p><p><b>How to fix:</b> {f.guidance.how_to_fix}</p></> : <p>Sign in to see the evidence.</p>}
          </details>)}
          <a className="btn" href={`/login?claim=${scan.id}`}>Sign in to unlock the full audit</a>
        </div>}
      </div>}
      {!scan && <p className="hint">Public repositories, no account needed. Your code is read, never executed.</p>}
    </div>
  );
}

function Echo() {
  const ref = useRef(null);
  useEffect(() => {
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    let raf = 0;
    const update = () => {
      raf = 0;
      const r = ref.current.getBoundingClientRect();
      ref.current.style.setProperty('--e', Math.min(1, Math.max(0, (innerHeight - r.top) / r.height)).toFixed(3));
    };
    const on = () => { raf ||= requestAnimationFrame(update); };
    addEventListener('scroll', on, { passive: true });
    addEventListener('resize', on);
    update();
    return () => { removeEventListener('scroll', on); removeEventListener('resize', on); cancelAnimationFrame(raf); };
  }, []);
  return <div className="echo" ref={ref} aria-hidden="true">{[5,4,3,2,1,0].map(i => <img key={i} src={wordbig} alt="" style={{ '--i': i }} />)}</div>;
}

const LOGIN_URL = '/login'; // mettre ici l’adresse de la page de connexion

const PANELS = [
  ['From alert to proof', [['Inspect', 'Read the code without running it'], ['Record', 'Keep evidence for each finding'], ['Patch', 'Update pinned Python dependencies'], ['Compare', 'See what was resolved, remains or is new']]],
  ['Plans (provisional)', [['Free, $0', '5 scans and 5 fixes a day'], ['Pro, $15/month', 'Private repos and automated PRs'], ['Team, $95/month', 'Roles and pooled quotas'], ['Enterprise, $500+/month', 'Private infrastructure']]],
  ['Quick answers', [['Do you run my code?', 'No, the analysis is static'], ['Do you prove exploits?', 'No, findings are signals to review'], ['Do you keep secrets?', 'No, their values are redacted']]],
];

function Header() {
  const [panel, setPanel] = useState(null);
  const [menu, setMenu] = useState(false);
  const dialog = useRef(null);
  const close = () => { setPanel(null); setMenu(false); };
  const show = e => {
    const item = e.target.closest('[data-gooey-index]');
    if (item) setPanel(Number(item.dataset.gooeyIndex));
  };
  const login = () => { close(); LOGIN_URL ? location.assign(LOGIN_URL) : dialog.current.showModal(); };
  useEffect(() => {
    addEventListener('gp-login', login);
    return () => removeEventListener('gp-login', login);
  }, []);
  return (<>
    <header onMouseLeave={close} onKeyDown={e => e.key === 'Escape' && close()}
      onBlur={e => !e.currentTarget.contains(e.relatedTarget) && close()}>
      <a className="brand" href="#top" onClick={close} onMouseEnter={() => setPanel(null)}><img src={icon} alt="" /><img src={word} alt="grepurpl" /></a>
      <div className="nav" onMouseOver={show} onFocus={show} onClick={() => setPanel(null)}><GooeyNav items={NAV} size="sm" frame={false} color="#a95fc5" activeTextColor="#fff" /></div>
      <div className="actions" onMouseEnter={() => setPanel(null)}>
        <button className="login" onClick={login}>Log in</button>
        <a className="btn" href="#top" onClick={close}>Get started</a>
      </div>
      <button className="burger" aria-expanded={menu} aria-label="Menu" onClick={() => setMenu(v => !v)}>{menu ? '✕' : '☰'}</button>
      {panel !== null && <div className="pop">
        <div className="popin">
          <h4>{PANELS[panel][0]}</h4>
          <div className="popgrid">{PANELS[panel][1].map(([t, d, img]) => <a key={t} href={NAV[panel].href} onClick={close}>{img && <img src={img} alt="" />}<span><b>{t}</b><small>{d}</small></span></a>)}</div>
        </div>
      </div>}
      {menu && <div className="sheet">
        {NAV.map(n => <a key={n.href} href={n.href} onClick={close}>{n.label}</a>)}
        <button className="login" onClick={login}>Log in</button>
        <a className="btn" href="#top" onClick={close}>Get started</a>
      </div>}
    </header>
    <dialog ref={dialog}>
      <h3>Log in is not open yet</h3>
      <p>grepurpl is in internal preview. You can already run audits from the open source repository.</p>
      <form method="dialog"><button className="login">Close</button> <a className="btn" href={REPO} target="_blank" rel="noreferrer">Open GitHub</a></form>
    </dialog>
  </>);
}

const AGENTS = [
  { title: 'Claude Code', ariaLabel: 'Claude Code', node: <img src={claudecode} alt="" /> },
  { title: 'Cursor', ariaLabel: 'Cursor', node: <CursorIcon /> },
  { title: 'Codex', ariaLabel: 'Codex', node: <img src={codex} alt="" /> },
  { title: 'Antigravity', ariaLabel: 'Antigravity', node: <img src={antigravity} alt="" /> },
  { title: 'OpenClaw', ariaLabel: 'OpenClaw', node: <img src={openclaw} alt="" /> },
  { title: 'GitHub Copilot', ariaLabel: 'GitHub Copilot', node: <CopilotIcon /> },
  { title: 'Gemini CLI', ariaLabel: 'Gemini CLI', node: <img src={geminicli} alt="" /> },
  { title: 'Windsurf', ariaLabel: 'Windsurf', node: <WindsurfIcon /> },
  { title: 'Cline', ariaLabel: 'Cline', node: <ClineIcon /> },
  { title: 'Kiro', ariaLabel: 'Kiro', node: <img src={kiro} alt="" /> },
  { title: 'opencode', ariaLabel: 'opencode', node: <OpenCodeIcon /> },
];

export default function App() {
  const card = useRef(null);
  return (<div className="lpage">
    <Header />


    <section className="hero" id="top">
      <div className="bg"><GradientASCII colors={['#672d7a', '#f6f0ff', '#d3a6e8', '#a95fc5']} cellSize={11} density={0.89} depthOfField={0.11} variation={2} /></div>
      <TextType as="h1" text={['Security findings you can inspect.', 'Fixes you can verify.']} typingSpeed={55} pauseDuration={2200} deletingSpeed={25} cursorStyle="underscore" cursorColor="#c88be0" />
      <ScrambledText className="sub" radius={90}>Audit a repository, patch it, then run the same checks again. grepurpl shows what disappeared, what remains and what your fix introduced.</ScrambledText>
      <Scan />
    </section>

    <section className="stage" aria-label="Dashboard preview">
      <div className="laser"><LaserFlow surfaceRef={card} color="#9b4dca" beamPosition={0.6} /></div>
      <div className="card" ref={card}><img src={dash} alt="grepurpl dashboard with findings, severity trend and a remediation diff" /></div>
      <p className="hint">Interface preview with sample data.</p>
    </section>

    <Reveal><section id="agents" className="mid agents">
      <h2>Plug it into the agent that writes your code</h2>
      <p>grepurpl runs as a local MCP server. Ask your agent to audit a folder, plan dependency fixes or compare two reports, without leaving your editor.</p>
      <LogoLoop logos={AGENTS} speed={70} logoHeight={34} gap={56} hoverSpeed={0} labels="inline" scaleOnHover ariaLabel="Coding agents that can use MCP" />
      <p className="hint">Setup is documented for Claude Code, Cursor and Codex. Other tools with local MCP support should connect the same way. Logos belong to their owners.</p>
      <a className="go" href={`${REPO}/blob/main/src/cerbere_flow/mcp_server.py`} target="_blank" rel="noreferrer">See the MCP server</a>
    </section></Reveal>

    <Sections />

    <section className="final" id="start">
      <div className="bg"><GradientASCII shape="rise" colors={['#672d7a', '#f6f0ff', '#d3a6e8', '#a95fc5']} cellSize={12} variation={2} /></div>
      <img src={icon} alt="" /><h2>Fix it. Then prove it.</h2>
      <a className="btn" href={REPO} target="_blank" rel="noreferrer">Get grepurpl on GitHub</a>
      <details><summary>Developer quick start</summary><pre>{`git clone ${REPO}
cd grepurpl && python -m pip install -e ".[dev]"
cerbere-audit --path examples/vulnerable-app --engines semgrep`}</pre><p>Needs Python 3.11+. Semgrep, Trivy and Gitleaks are installed separately.</p></details>
    </section>

    <footer>
      <div className="cols">
        <div><a className="brand" href="#top"><img src={icon} alt="" /><img src={word} alt="grepurpl" /></a><p>Evidence-driven security assessment for software repositories.</p></div>
        {[
          ['Product', [['How it works', '#how'], ['Plans', '#plans'], ['FAQ', '#faq']]],
          ['Developers', [['Repository', REPO], ['Documentation', `${REPO}/tree/main/docs`], ['API', `${REPO}/blob/main/docs/API.md`], ['Changelog', `${REPO}/blob/main/CHANGELOG.md`]]],
          ['Trust', [['Security policy', `${REPO}/blob/main/SECURITY.md`], ['Threat model', `${REPO}/blob/main/docs/SANDBOX-THREAT-MODEL.md`], ['Roadmap', `${REPO}/blob/main/docs/ROADMAP.md`], ['License', `${REPO}/blob/main/LICENSE`], ['Docs', '/docs'], ['Pricing', '/pricing']]],
        ].map(([h, l]) => <nav key={h} aria-label={h}><h4>{h}</h4>{l.map(([t, u]) => <a key={t} href={u} {...(u[0] === '#' ? {} : { target: '_blank', rel: 'noreferrer' })}>{t}</a>)}</nav>)}
      </div>
      <p className="legal">© 2026 grepurpl. Open source under Apache 2.0.</p>
      <Echo />
    </footer>
  </div>);
}
