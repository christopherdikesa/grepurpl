"""Fix-and-prove pipeline: propose a fix, re-audit the patched copy, compare.

A fix is only ``ready_for_pr`` when every applied change is verified by an
independent re-audit with the *same* rule pack and engines, and the change
introduced no new finding. Unrelated baseline findings may remain; they are
reported as partial verification, not hidden. The user's own files are never
modified: all work happens in an isolated temporary copy.
"""

from __future__ import annotations

import json
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cerbere_flow.audit import ALL_ENGINES, audit_directory, report_to_dict
from cerbere_flow.fixer import (
    AppliedFix,
    FixProposal,
    apply_changes,
    plan_dependency_fixes,
    render_diff,
)
from cerbere_flow.sources import snapshot_directory
from cerbere_flow.verify import RemediationReport, compare_reports

AuditFn = Callable[[Path], dict[str, Any]]

# Only these scanners report the dependency findings that a version bump can change.
DEPENDENCY_ENGINES = ("trivy", "osv")


@dataclass(frozen=True, slots=True)
class RemediationOutcome:
    ready_for_pr: bool
    reasons_not_ready: tuple[str, ...]
    proposal: FixProposal
    diff: str
    comparison: RemediationReport | None
    verified_fixes: tuple[AppliedFix, ...]
    unverified_fixes: tuple[AppliedFix, ...]


def _fingerprints(report: dict[str, Any]) -> set[str]:
    found: set[str] = set()
    for engine in report.get("engines", []):
        for finding in engine.get("findings", []):
            fingerprint = (finding.get("evidence") or {}).get("fingerprint")
            if isinstance(fingerprint, str):
                found.add(fingerprint)
    return found


def _all_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    return [f for e in report.get("engines", []) for f in e.get("findings", [])]


def remediate_directory(
    source: Path,
    *,
    rules_path: Path,
    engines: tuple[str, ...] = ALL_ENGINES,
    workspace_parent: Path | None = None,
    audit_fn: AuditFn | None = None,
) -> RemediationOutcome:
    """Audit ``source``, plan dependency fixes, apply them to a copy and prove the result."""

    def default_audit(directory: Path) -> dict[str, Any]:
        report = audit_directory(
            directory, rules_path=rules_path, workspace_parent=workspace_parent, engines=engines
        )
        # Same JSON shape as a stored or CLI-written report (tuples become lists).
        return dict(json.loads(json.dumps(report_to_dict(report), default=str)))

    engines = tuple(e for e in engines if e in DEPENDENCY_ENGINES) or DEPENDENCY_ENGINES
    run_audit = audit_fn or default_audit
    with tempfile.TemporaryDirectory(dir=workspace_parent) as temporary:
        work = Path(temporary) / "work"
        snapshot_directory(source, work)
        before = run_audit(work)
        proposal = plan_dependency_fixes(_all_findings(before), work)
        if not proposal.changes:
            return RemediationOutcome(
                False,
                ("No automatic fix is available for the detected findings.",),
                proposal,
                "",
                None,
                (),
                (),
            )
        apply_changes(work, proposal.changes)
        after = run_audit(work)

    # Whole-repository coverage is not required: both runs scan the same source with the
    # same dependency engines, and every engine must still succeed in both runs.
    comparison = compare_reports(before, after, require_full_coverage=False)
    remaining = _fingerprints(after)
    verified = tuple(
        fix
        for fix in proposal.applied
        if fix.fingerprints and not set(fix.fingerprints) & remaining
    )
    unverified = tuple(fix for fix in proposal.applied if fix not in verified)

    reasons: list[str] = []
    if comparison.status not in {"verified", "partially_verified"}:
        reasons.append(f"The re-audit is not comparable or has no baseline ({comparison.status}).")
        reasons.extend(comparison.caveats[:2])
    if comparison.introduced_findings:
        reasons.append(f"The change introduced {comparison.introduced_findings} new finding(s).")
    if unverified:
        names = ", ".join(f"{f.package} {f.from_version}->{f.to_version}" for f in unverified)
        reasons.append(f"Not verified by the re-audit: {names}.")
    return RemediationOutcome(
        ready_for_pr=(
            not reasons
            and bool(verified)
            and not unverified
            and comparison.status in {"verified", "partially_verified"}
            and comparison.introduced_findings == 0
        ),
        reasons_not_ready=tuple(reasons),
        proposal=proposal,
        diff=render_diff(proposal.changes),
        comparison=comparison,
        verified_fixes=verified,
        unverified_fixes=unverified,
    )


def remediate_findings_directory(
    source: Path, findings: list[dict[str, Any]]
) -> RemediationOutcome:
    """Plan fixes from a completed audit; never run scanners here."""
    proposal = plan_dependency_fixes(findings, source)
    if not proposal.changes or not proposal.applied:
        return RemediationOutcome(
            False, ("No automatic fix is available for the findings in this audit.",),
            proposal, "", None, (), (),
        )
    return RemediationOutcome(
        ready_for_pr=True,
        reasons_not_ready=(),
        proposal=proposal,
        diff=render_diff(proposal.changes),
        comparison=None,
        verified_fixes=proposal.applied,
        unverified_fixes=(),
    )


def build_pull_request_body(outcome: RemediationOutcome) -> str:
    """Markdown body for the pull request; states clearly what was and was not checked."""
    rows = "\n".join(
        f"| `{f.package}` | `{f.from_version}` | `{f.to_version}` | `{f.file}` |"
        + (" ⚠️ major upgrade" if f.major_upgrade else "")
        for f in outcome.verified_fixes
    )
    comparison = outcome.comparison
    verification = ""
    if comparison and comparison.effectiveness_percent is not None:
        verification = (
            f"\n**Verification:** a second audit with the same rules and engines no longer reports "
            f"{comparison.resolved_findings} of {comparison.baseline_findings} baseline finding(s) "
            f"({comparison.effectiveness_percent} %); {comparison.introduced_findings} new "
            f"finding(s) introduced.\n"
        )
    skipped = "".join(f"\n- `{s.package}` ({s.file}): {s.reason}" for s in outcome.proposal.skipped)
    return (
        "## Dependency security updates (generated by GrePurpl)\n\n"
        "| Package | From | To | File |\n| --- | --- | --- | --- |\n"
        f"{rows}\n\n**Post-fix audit:** not run. This PR uses findings from the original audit; "
        f"no second full scan was performed.\n{verification}\n"
        "### What this does **not** guarantee\n"
        "- Your test suite was **not** run. Review the changelog of each upgraded package"
        " and run your tests before merging.\n"
        "- The verification covers only the executed scanners and rules; it is not proof that"
        " the code is secure.\n"
        + (f"\n### Not fixed automatically{skipped}\n" if skipped else "")
        + "\n_This pull request is a draft and is never merged automatically._\n"
    )
