import PageShell from "../PageShell";

export const metadata = { title: "Evals — grepurpl" };

export default function Evals() {
  return (
    <PageShell>
      <h1>Evals</h1>
      <p className="note">No public results yet. We would rather publish nothing than numbers we cannot defend.</p>
      <h2>What exists today</h2>
      <p>Automated tests check every rule against code that is vulnerable and code that looks similar but is safe, and check that a fix is only called verified when a second audit confirms it. These are regression tests, not accuracy claims.</p>
      <h2>What we will measure</h2>
      <ul>
        <li><b>Detection:</b> precision and recall per rule on intentionally vulnerable apps (OWASP Juice Shop, NodeGoat, DVWA).</li>
        <li><b>Fix verification:</b> share of proposed fixes that remove the finding without adding a new one.</li>
        <li><b>Coverage:</b> languages and vulnerability classes handled, and those that are not.</li>
      </ul>
      <h2>How we will publish</h2>
      <p>Tool versions, rule versions, the dataset, the labels and the raw outputs, so you can rerun everything. The score shown in the product stays provisional until this exists.</p>
    </PageShell>
  );
}
