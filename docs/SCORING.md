# Scoring contract

**Status: experimental, internal-only (observed-risk-v0.1).**

Cerbere must never tell a user that a repository is "secure", "safe", or "correct"
because a scan returned no findings. A scanner can only report what its enabled
and applicable checks observed in a specific source snapshot.

## Separate concepts

Every assessment must keep these concepts separate:

1. **Observed-risk score** — deterministic score derived from confirmed findings
   in the checks that actually ran.
2. **Check execution coverage** — executed applicable checks divided by the
   applicable checks in a named, versioned rule pack, broken down by detected language.
3. **Unconfirmed signals** — detections that have not met the confirmation bar.
4. **Verification status** — whether a finding was independently validated,
   not merely emitted by a scanner.
5. **Assessment scope** — commit SHA, languages, files, ecosystems, rule-pack
   version, tools and versions, exclusions, failures and skipped checks.

The score is not CVSS, a compliance certification, or a probability that an
application will be breached. CVSS v4.0 describes vulnerability severity; it
does not measure the security of an entire repository.

## v0.1 implementation

Audit reports now include `language_check_coverage`: for each detected language, the configured check IDs, each check's execution state (`executed`, `executed_partial_scope`, or `not_executed`), applicable/executed check counts, and a language execution status (`configured_rules_executed`, `configured_rules_partial`, `not_executed`, or `unsupported`). This reports only whether the configured local Semgrep rules ran for files classified under that language; it is not a claim of complete language coverage, rule quality, precision, or recall. The aggregate score gate remains conservative and withholds a score when enabled engine/source checks are incomplete.

The current internal primitive uses explicit, versioned severity weights:

| Severity | Risk points |
| --- | ---: |
| Critical | 40 |
| High | 20 |
| Medium | 8 |
| Low | 2 |
| Info / Unknown | 0 |

Only confirmed findings affect risk points. Detected, not-confirmed and
indeterminate signals remain visible as separate counts. False positives are
excluded from risk points but retain their audit trail.

**A numeric score is withheld** if any applicable rule failed or was skipped,
if any signal remains unresolved, or if a confirmed finding has unknown
severity. This prevents an incomplete scan or ambiguous result from appearing
as a reassuring 100/100.

When eligible:

score = max(0, 100 - min(100, sum(confirmed finding weights)))

These weights are provisional engineering defaults, not sector benchmarks.
They must not be marketed or exposed as a validated security grade. The
calculation is intentionally simple and deterministic so it can be tested,
reproduced and replaced with a calibrated model without changing finding data.

## Evidence required for every finding

At minimum, retain:

- Stable finding ID and rule ID.
- Scanner/tool name and exact version.
- Commit SHA assessed.
- File path and line range where applicable.
- Evidence hash and machine-readable evidence.
- Severity and the rationale for it.
- Status and confidence/verification method.
- Rule-pack version and execution result.

Dynamic exploit confirmation must be isolated, explicitly authorized and
repeatable. Static detection alone must not be described as proof of exploitability.

## Release gates before public scoring

Do not publish a score until all are true:

- A versioned benchmark corpus contains vulnerable, fixed and clean fixtures.
- Expected findings and expected non-findings are reviewed by humans.
- Precision, recall, false-positive rate and false-negative rate are measured
  per rule and per language.
- Per-language rule counts and unsupported-language limitations are visible to users.
- Results are reproducible for the same commit, engine and rule-pack versions.
- Score changes are explainable and covered by regression tests.
- The model has been compared against established tools on the same fixtures.

A score of 100 means only that this specific scoring model found no confirmed
risk points in the completed applicable rule set and that no unresolved
signals remain. It never means "the repository is secure".


Findings located under test and demo paths remain in the canonical `findings`
collection and are additionally listed in `non_scored_findings`. They do not
contribute risk points to the production observed-risk score. This is a scoring
scope distinction, not a suppression rule: secrets and other signals in tests
remain visible for review.

Reports use `CheckCoverage` and the JSON fields `applicable_checks`,
`executed_checks`, `failed_checks`, and `skipped_checks`. The previous
Python `RuleCoverage` class remains as a deprecated compatibility model; the
report JSON schema was bumped to version 5.
