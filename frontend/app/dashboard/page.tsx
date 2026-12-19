import Link from "next/link";
import { Activity, Bell, CheckCircle2, ChevronDown, CircleHelp, Code2, FileClock, FileSearch, GitPullRequest, LayoutDashboard, LockKeyhole, MoreHorizontal, Plus, ScanLine, Settings, ShieldAlert, ShieldCheck, Users, Workflow } from "lucide-react";

const groups = [
  { label: "WORKSPACE", items: [{name:"Overview",icon:LayoutDashboard,active:true},{name:"Repositories",icon:Code2},{name:"Findings",icon:ShieldAlert},{name:"Fixes & PRs",icon:GitPullRequest},{name:"Scans & Audits",icon:ScanLine},{name:"Reports",icon:FileSearch},{name:"Activity",icon:Activity}] },
  { label: "MANAGE", items: [{name:"Integrations",icon:Workflow},{name:"Team",icon:Users},{name:"Settings",icon:Settings}] },
];
const repositories = [{name:"api-service",branch:"main"},{name:"web-platform",branch:"develop"},{name:"worker-jobs",branch:"main"}];

export default function DashboardPage() {
  return <main className="app-shell">
    <aside className="sidebar">
      <Link href="/" className="brand side-brand"><span className="brand-mark"><ShieldCheck size={18}/></span><span>CERBERE <i>FLOW</i></span></Link>
      <button className="workspace-switch"><span className="workspace-avatar">W</span><span><small>WORKSPACE</small><b>Workspace demo</b></span><ChevronDown size={15}/></button>
      {groups.map(group=><div className="side-group" key={group.label}><small>{group.label}</small>{group.items.map(item=>{const Icon=item.icon;return <Link href="/dashboard" key={item.name} className={item.active?"side-link active":"side-link"}><Icon size={17}/>{item.name}</Link>;})}</div>)}
      <div className="sidebar-bottom"><div className="help-card"><CircleHelp size={17}/><span><b>Need help?</b><small>Read the documentation</small></span></div><div className="profile-row"><span className="profile-avatar">CD</span><span><b>Demo workspace</b><small>Preview environment</small></span><MoreHorizontal size={17}/></div></div>
    </aside>
    <section className="dashboard-main">
      <header className="dash-topbar"><div className="breadcrumbs">Workspace <span>/</span> Overview</div><div className="dash-top-actions"><span className="preview-label">PREVIEW MODE</span><button aria-label="Notifications"><Bell size={18}/></button><button aria-label="Help"><CircleHelp size={18}/></button><span className="profile-avatar">CD</span></div></header>
      <div className="dash-content">
        <div className="dash-title-row"><div><div className="eyebrow">OVERVIEW</div><h1>Security overview</h1><p>Monitor your repositories and track verified remediation.</p></div><button className="button button-dark" disabled><Plus size={16}/> Add repository</button></div>
        <div className="notice"><ShieldCheck size={19}/><div><b>This is a product preview</b><p>Metrics are intentionally empty. Scores and findings will appear only after real audits are connected.</p></div></div>
        <div className="metric-grid">
          <article className="metric-card"><div><span>SECURITY POSTURE</span><ShieldCheck size={17}/></div><strong>— <small>/ 100</small></strong><p>Awaiting first audit</p></article>
          <article className="metric-card"><div><span>OPEN FINDINGS</span><ShieldAlert size={17}/></div><strong>—</strong><p>No repository data</p></article>
          <article className="metric-card"><div><span>VERIFIED FIXES</span><CheckCircle2 size={17}/></div><strong>—</strong><p>No retests recorded</p></article>
          <article className="metric-card"><div><span>REPOSITORIES</span><Code2 size={17}/></div><strong>0</strong><p>Connected repositories</p></article>
        </div>
        <div className="dash-grid">
          <article className="panel"><div className="panel-heading"><div><h2>Risk by category</h2><p>Finding distribution across your repositories</p></div><button disabled>All repos</button></div><div className="risk-empty"><div className="risk-icon"><Activity size={22}/></div><b>No risk data available</b><span>Run an audit to populate this chart.</span></div><div className="legend">{["Dependencies","Secrets","Code","Configuration"].map((v,i)=><span key={v}><i className={"legend-dot dot-"+i}/>{v}</span>)}</div></article>
          <article className="panel"><div className="panel-heading"><div><h2>Verification activity</h2><p>Recent remediation checks</p></div><FileClock size={18}/></div><div className="verification-empty"><ShieldCheck size={25}/><b>No verification runs yet</b><span>Verified fixes will be listed here.</span></div></article>
        </div>
        <article className="panel repo-panel"><div className="panel-heading"><div><h2>Repositories</h2><p>Repositories connected to this workspace</p></div><Link href="/" className="small-link">Learn about repository audits</Link></div><div className="table-wrap"><table><thead><tr><th>REPOSITORY</th><th>DEFAULT BRANCH</th><th>LAST AUDIT</th><th>STATUS</th><th/></tr></thead><tbody>{repositories.map(r=><tr key={r.name}><td><span className="repo-icon"><Code2 size={15}/></span><b>{r.name}</b></td><td><code>{r.branch}</code></td><td>—</td><td><span className="status-pill">Not scanned</span></td><td><MoreHorizontal size={17}/></td></tr>)}</tbody></table></div><div className="table-foot">Illustrative rows only · No repositories are connected</div></article>
        <div className="dash-footnote"><LockKeyhole size={14}/> Your security data will be scoped to your authenticated workspace.</div>
      </div>
    </section>
  </main>;
}
