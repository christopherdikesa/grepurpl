import PageShell from "../PageShell";

export const metadata = { title: "Docs — grepurpl" };

export default function Docs() {
  return (
    <PageShell>
      <h1>Docs</h1>
      <h2 id="quickstart">Quick start</h2>
      <ol>
        <li>Paste a public GitHub URL on the home page. No account needed; scans are rate-limited.</li>
        <li>Sign in to unlock every finding, upload a ZIP, schedule scans and talk to the agents.</li>
      </ol>
      <h2 id="mcp">Use grepurpl from your coding agent (MCP)</h2>
      <p>The MCP server runs on your machine over stdio. Your code stays local and is only read, never changed.</p>
      <pre>{`git clone <your repo> && cd <your repo> && pip install ".[mcp]"
export GREPURPL_RULES=$PWD/rules/semgrep.yml   # the rule pack
claude mcp add grepurpl -- grepurpl-mcp
# Cursor / Codex: add {"command": "grepurpl-mcp"} to your MCP settings`}</pre>
      <table><thead><tr><th>Tool</th><th>What it does</th></tr></thead><tbody>
        <tr><td><code>audit_path</code></td><td>Audit a local folder (code, secrets, dependencies)</td></tr>
        <tr><td><code>audit_github</code></td><td>Audit a public GitHub repository</td></tr>
        <tr><td><code>plan_fixes</code></td><td>Dry-run dependency fixes with a verified diff</td></tr>
        <tr><td><code>compare_audits</code></td><td>Prove a fix by comparing two audits</td></tr>
        <tr><td><code>list_agents</code>, <code>agent_brief</code></td><td>Get the Red, Blue, Green or Yellow team prompt for your agent</td></tr>
      </tbody></table>
      <h2 id="cli">Command line</h2>
      <pre>{`cerbere-audit --path ./app --output before.json
cerbere-fix --path ./app --patch-out fix.patch
cerbere-compare before.json after.json`}</pre>
      <h2 id="api">API</h2>
      <table><thead><tr><th>Endpoint</th><th>Purpose</th></tr></thead><tbody>
        <tr><td><code>POST /v1/public/scans</code></td><td>Anonymous scan of a public repo</td></tr>
        <tr><td><code>POST /v1/audits</code>, <code>/v1/audits/zip</code></td><td>Queue an audit (signed in)</td></tr>
        <tr><td><code>GET /v1/audits/&#123;id&#125;</code>, <code>/findings</code>, <code>/diff</code></td><td>Report, findings, changes since last audit</td></tr>
        <tr><td><code>/v1/schedules</code></td><td>Recurring scans</td></tr>
        <tr><td><code>/v1/inbox</code></td><td>Talk to the four agents</td></tr>
      </tbody></table>
      <p className="note">Honest limits today: scanning is static (your code is never executed), only Python is covered by code rules, automatic fixes cover Python dependencies pinned in requirements files, and exploit validation is not live.</p>
    </PageShell>
  );
}
