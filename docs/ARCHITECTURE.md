# Architecture (initial)

## Design principles

- Deterministic engines produce machine-readable signals.
- A finding is not automatically a confirmed vulnerability.
- Every result is bound to an immutable source revision.
- Tool versions, rule-pack versions, configuration and execution outcomes
  are recorded for reproducibility.
- Failed, skipped and unsupported checks remain visible.
- AI may explain or propose a remediation; it must not silently upgrade
  confidence or severity.
- Repository source code is untrusted input.

## Assessment pipeline

1. Validate and normalize the repository URL.
2. Resolve the repository and immutable commit SHA.
3. Retrieve source with bounded size, file count and time.
4. Inventory languages, manifests and supported file types.
5. Run deterministic analyzers in isolated workers.
6. Normalize tool output into the Finding model.
7. Deduplicate findings without discarding provenance.
8. Validate selected findings where safe and authorized.
9. Calculate observed-risk and coverage independently.
10. Persist a signed/provenance-rich report.

## Trust boundaries

- The API must never execute repository code.
- Static analyzers must operate with least privilege and bounded resources.
- Dynamic validation requires explicit authorization and a disposable,
  isolated environment with restricted network access.
- Secrets discovered in source must be redacted from logs and public reports.
- Repository content must never be treated as trusted instructions for AI.
- No customer source code may be used for model training by default.

## Reproducibility record

An assessment should retain at least:

- Repository canonical URL and immutable commit SHA.
- Start/end timestamps and assessment status.
- Engine names and exact versions.
- Rule-pack identifier and version.
- Detected languages and analyzed file inventory.
- Exclusions, skipped rules, failed rules and reasons.
- Normalized findings and evidence hashes.
- Score model version and input summary.

## Initial implementation scope

The first vertical slice is static analysis of public GitHub repositories.
It must not execute build scripts, package lifecycle hooks, tests, containers
or other repository-controlled code. Dynamic testing is a later, separately
authorized capability.
