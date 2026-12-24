# Remediation verification

Cerbere can answer *"did my fix work, and by how much?"* by comparing two audits of the same
project: a **baseline** (before) and a **candidate** (after).

```bash
cerbere-audit --path ./app       --output before.json
cerbere-audit --path ./app-fixed --output after.json
cerbere-compare before.json after.json
```

## How findings are matched

Each finding carries a **fingerprint** that is stable across revisions:

| Engine | Fingerprint inputs | Deliberately excluded |
| --- | --- | --- |
| Semgrep | rule id, repository-relative path, matched source text (whitespace-normalised) | line numbers, temporary workspace path |
| Trivy | vulnerability id, manifest path, package name | installed version (a version bump makes the finding *disappear*) |

Matching uses multisets, so two identical vulnerable lines in one file count as two findings.

## Output

| Field | Meaning |
| --- | --- |
| `status` | `verified`, `partially_verified`, `regressions_detected`, `no_baseline_findings` or `not_comparable` |
| `baseline_findings` | Detections in the *before* audit |
| `resolved_findings` | Baseline detections no longer reported |
| `remaining_findings` | Baseline detections still reported |
| `introduced_findings` | Detections that exist only *after* (regressions) |
| `effectiveness_percent` | `resolved / baseline × 100` (`null` if there is no baseline finding) |
| `detected_risk_points_*` | Severity-weighted sum of detections before/after (same weights as [Scoring](SCORING.md)) |
| `net_risk_reduction_percent` | `(before − after) / before × 100`; **negative if the fix made things worse** |
| `caveats` | Everything that weakens the claim |

## When no percentage is produced (`not_comparable`)

The comparison is refused when:

- either audit has incomplete scan coverage or a failed/deselected engine;
- the two audits used different rule packs (`rules_digest` differs);
- they ran different engine sets or engine versions;
- the Trivy database version or update timestamps differ (schema v4+);
- an engine version is missing or unknown;
- any engine did not finish with `success` in either audit.

These rules matter: a scanner that times out, changes version, or is missing after the fix must never look like a perfect fix.

## What the percentage does and does not mean

**It means:** *of the signals these specific checks reported before, this share is no longer
reported.*

**It does not mean:** the code is secure, the remaining or fixed issues were truly exploitable, or
that unscanned languages and vulnerability classes are fine. Static findings may be unconfirmed
signals: this comparison measures whether the same checks still report them, not whether application
behavior is safe. A fix can also silence a rule without removing the weakness. Treat `100 %` as
"the executed checks are quiet", never as a guarantee.

Stronger proof is planned: re-running an **exploit regression test** against the fixed code
(fails before, passes after) in an isolated sandbox. See the [Roadmap](ROADMAP.md).
