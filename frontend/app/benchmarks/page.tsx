import PageShell from "../PageShell";

export const metadata = { title: "Benchmarks — grepurpl" };

export default function Benchmarks() {
  return (
    <PageShell>
      <h1>Benchmarks</h1>
      <p className="note">Not published yet. This page states the protocol we commit to before any number appears.</p>
      <table><thead><tr><th>Question</th><th>Method</th><th>Status</th></tr></thead><tbody>
        <tr><td>Do we find known flaws?</td><td>Run on OWASP Juice Shop, NodeGoat, DVWA with labelled vulnerabilities; report recall and false positives per rule</td><td>Planned</td></tr>
        <tr><td>Are our fixes real?</td><td>Apply the fix to a copy, re-run the same rules, require the finding gone and nothing new</td><td>Built, not yet measured at scale</td></tr>
        <tr><td>How fast is an audit?</td><td>Median and 95th percentile time on a fixed set of public repos of several sizes</td><td>Planned</td></tr>
        <tr><td>How do we compare to other tools?</td><td>Same dataset, same labels, each tool at its defaults, results with versions</td><td>Planned</td></tr>
      </tbody></table>
      <h2>Rules we hold ourselves to</h2>
      <ul>
        <li>Publish where we lose, not only where we win.</li>
        <li>Never tune rules on the benchmark data and then report on it.</li>
        <li>Version every number: tool, rules, dataset, date.</li>
      </ul>
    </PageShell>
  );
}
