import PageShell from "../PageShell";

export const metadata = { title: "Pricing — grepurpl" };

export default function Pricing() {
  return (
    <PageShell>
      <h1>Pricing</h1>
      <p className="note">grepurpl is in internal preview and billing is not live. Prices will be set with our first customers, so none are shown yet.</p>
      <table>
        <thead><tr><th /><th>Free</th><th>Pro</th><th>Team</th></tr></thead>
        <tbody>
          <tr><td>Who</td><td>Anyone with a public repo</td><td>Solo developers and founders</td><td>Startups and teams</td></tr>
          <tr><td>Scans</td><td>Anonymous scan of public GitHub repos, rate-limited</td><td>Private sources by ZIP, more scans</td><td>Shared workspace, higher limits</td></tr>
          <tr><td>Report</td><td>Summary with finding counts</td><td>Full audit with evidence and limits</td><td>Full audit for the whole team</td></tr>
          <tr><td>Fixes</td><td>—</td><td>Verified dependency-fix plans</td><td>Same, plus pull requests when available</td></tr>
          <tr><td>Loop</td><td>—</td><td>Scheduled scans (every 1 to 168 hours)</td><td>Same, plus alerts when they ship</td></tr>
          <tr><td>Agents</td><td>—</td><td>Inbox with the four agents, MCP server</td><td>Same</td></tr>
        </tbody>
      </table>
      <h2>Coming later</h2>
      <p>Alerts to Slack, Discord, Teams and WhatsApp, telemetry export (for example to Datadog) and card payments. We list them so you know they are not there yet.</p>
    </PageShell>
  );
}
