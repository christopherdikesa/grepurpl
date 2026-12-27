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

1. Validate the input: GitHub URL, ZIP archive or local folder.
2. Resolve an immutable revision: commit SHA (GitHub) or content digest (ZIP / folder).
3. Retrieve or extract the source into an isolated workspace with bounded size, file count and time.
4. Inventory languages, manifests and supported file types.
5. Run deterministic analyzers in isolated workers.
6. Normalize tool output into the Finding model.
7. Deduplicate findings without discarding provenance.
8. Validate selected findings where safe and authorized.
9. Calculate observed-risk and coverage independently.
10. Persist a signed/provenance-rich report.
11. Optionally compare two reports to verify a remediation (`verify.py`).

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

Dynamic validation controls and current implementation gaps are documented in
[`SANDBOX-THREAT-MODEL.md`](SANDBOX-THREAT-MODEL.md) and the
[`DYNAMIC-VALIDATION-RUNBOOK.md`](DYNAMIC-VALIDATION-RUNBOOK.md). The sandbox module only
builds an argument vector; it does not execute containers or make the worker
host secure.

## Modules

| Module | Role |
| --- | --- |
| `repository.py` | Strict GitHub URL validation |
| `github.py` | Bounded REST ingestion |
| `sources.py` | ZIP and folder ingestion |
| `inventory.py` | Technologies, dependencies, entrypoints, modules, sensitive zones, taint flows and inventory coverage |
| `taint.py` | Conservative intraprocedural Python source-to-sink analysis; parses code without execution |
| `engines.py` | Semgrep / Trivy adapters and output parsing |
| `models.py` | Finding, Evidence, CheckCoverage |
| `scoring.py` | Observed-risk score (internal) |
| `audit.py` | Orchestration and report |
| `verify.py` | Before/after remediation verification |
| `sandbox.py` | Constrained Docker argv builder for trusted validation harnesses |
| `validation.py` | Revision-scoped authorization and dynamic evidence interpretation |
| `benchmark.py` | Precision / recall primitives |
| `cli.py` | `cerbere-audit`, `cerbere-compare` |
| `api.py` | Tenant-scoped, read-only FastAPI endpoints for persisted reports |


## Repository intelligence scope

The current inventory parses Python with the standard-library AST and performs bounded lexical discovery for JavaScript/TypeScript Express routes. It reads Python project/requirements manifests and package.json dependency groups. It does not execute repository code. Route and sensitive-zone matches are discovery signals, not vulnerability findings; dynamic route construction, decorators, aliases, dependency injection and framework conventions may be missed. Unsupported languages, skipped files and parse errors are exposed in the inventory coverage. Framework version values are manifest declarations, not proof of the installed runtime version.


## Initial Python taint analysis

The first taint-analysis pass tracks selected HTTP request inputs (`request` / `req` query, body, form, JSON, cookie and header access) through local assignments, string concatenation and f-strings to selected SQL, command-execution, dynamic-code-execution and file-access sinks. It performs no imports or code execution. Flows are discovery signals, not confirmed vulnerabilities.

This first pass is intraprocedural and intentionally incomplete: it does not yet resolve calls across functions or modules, object attributes, aliases through containers, framework-specific request wrappers, custom sanitizers, or all control-flow conditions. It can produce false positives and false negatives. A parameterized SQL call with a constant query string is not reported merely because its separate parameter tuple contains user input. Results must be reviewed and, where authorized, validated dynamically before being classified as exploitable.
