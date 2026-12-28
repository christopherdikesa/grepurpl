# Analysis engines

## Semgrep

The first local ruleset is in `rules/semgrep.yml`. Cerbere invokes Semgrep
with a local configuration only; it does not download remote rule packs at
audit time. Findings remain `detected`, never automatically `confirmed`.

The local pack contains selected high-signal rules for Python, JavaScript/TypeScript, Go,
Java, PHP, Ruby, Rust and C#. It focuses on common injection and unsafe-execution patterns;
it is not comprehensive coverage of any vulnerability class.

## Trivy

Trivy filesystem scanning is used for dependency vulnerability detection.
The adapter requests offline database operation and does not update the
vulnerability database during an audit. A missing or stale database must be
reported as an engine error/unavailable state, never as "no vulnerabilities".

Production deployments must provision a versioned vulnerability database
out-of-band, record its build timestamp and digest, and define a maximum
acceptable database age. The CLI adapter must not silently fetch a database
from an untrusted repository context.

## Zizmor

Zizmor audits local GitHub Actions workflow and action definitions using its
versioned JSON v1 output. GrePurpl disables configuration loading and passes only
workflow/action files from the supplied repository snapshot. By default it runs
offline; this deliberately skips GitHub API-dependent audits such as known-vulnerable
action references and commit provenance, so the engine reports partial coverage
rather than a clean result. To enable those checks, set
`GREPURPL_ZIZMOR_ONLINE=1` and provide a read-only `GITHUB_TOKEN` to the worker.
Findings remain detected signals and are not proof that a workflow has been exploited.

## OSV-Scanner

OSV-Scanner checks supported dependency lockfiles against a locally provisioned OSV
vulnerability database. Audits run with `--offline`; repository manifests and package
metadata are not sent to OSV.dev. The worker rejects a missing database and a database
older than `GREPURPL_OSV_MAX_DB_AGE_HOURS` (default 72 hours). Set
`GREPURPL_OSV_CACHE_DIR` and `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` to the same
provisioned cache path. Refresh the cache out of band and rebuild/redeploy workers.

OSV and Trivy overlap in dependency coverage but use different advisory data and
parsers. Their findings are kept as separate evidence sources rather than silently
deduplicated. A clean OSV result applies only to supported lockfiles and ecosystems.
OSV findings with fixed versions can feed the existing safe remediation planner for
pinned Python `requirements*.txt` files; other ecosystems remain report-only.

## OWASP ZAP baseline

Domain assessments combine the built-in TLS/header/cookie checks with the OWASP ZAP
baseline scan. GrePurpl uses a one-minute spider window and passive rules only. ZAP
does not run active scanning, authentication attempts, payload injection or exploit
attempts. The spider issues ordinary HTTP requests to discovered in-scope paths, so
the domain owner must authorize the scan and understand application GET behavior.

The ZAP engine is unavailable until the worker egress guard is enabled after
host/container network filtering blocks private, loopback, link-local and metadata
destinations. The worker must not expose a general-purpose unrestricted scanner.

## Checkov

Checkov runs its built-in IaC policies against Terraform, Kubernetes, Docker and
supported cloud configuration files. It uses JSON output, soft-fail semantics so
policy findings remain data rather than process failures, and disables remote policy
downloads. Findings are policy failures, not proof of exploitability.

## Gitleaks

Secret scanning runs `gitleaks dir` on the isolated workspace with `--redact=100`, so secret
values are masked by the tool itself. Cerbere additionally discards the raw `Secret`/`Match` fields
and keeps only: rule id, repository-relative file, line/column range, and a fingerprint.

- **Fingerprint** = rule id + path + the source line with the secret's columns cut out. It survives
  line shifts and secret rotation (a rotated but still hard-coded secret is still the same finding),
  and contains no secret material.
- **Exit codes**: Cerbere requests `--exit-code 2` for leaks, so `0` = clean, `2` = leaks found,
  anything else = failure (`partial_failure`/`error`, never "clean").
- **Severity**: every hit is `high` and mapped to CWE-798; confirmation (is the credential live?) is
  out of scope and must never be attempted against third-party services.
- **Scope**: current files only, not git history (GitHub ingestion does not fetch history). Files over
  2 MB are not scanned. Built-in Gitleaks rules only; it ignores documented example keys and
  low-entropy strings, so a clean result does not prove no secret exists.
- Fixing a leak means **rotating the credential**; removing it from the code is not enough. Reports
  and the fix verification say nothing about whether the old secret was revoked.

## Execution model

Analyzers are located with the caller's `PATH` (so virtualenv/pipx installs work) and started by
absolute path with a **minimal environment** (`PATH`, `HOME=/tmp`): tokens and credentials of the
caller are never inherited. Exact tool versions are recorded in every report.

Trivy reads its offline database from `CERBERE_TRIVY_CACHE_DIR` (or `cache_dir=`), because `HOME`
is not the user's real home.

## Rule pack

`rules/semgrep.yml` currently covers selected SQL concatenation, shell/command injection,
dynamic evaluation, unsafe deserialization, unsafe YAML loading, disabled TLS verification,
React raw HTML and request-controlled fetch patterns across its supported languages. Each rule
has positive or negative regression fixtures where practical, checked by `tests/test_rules.py`.
The pack's SHA-256 is stored as `rules_digest`
in every report; only audits with the same digest can be compared.

## GrePurpl hardening checks

The built-in `hardening` engine inspects common GitHub Actions, Dockerfile, Docker Compose,
Kubernetes, Terraform and web-configuration patterns as data. It never executes repository code.
Its results are heuristic signals, not proof of exploitability, and do not replace a full IaC policy
engine or deployment-specific review.

## Engine selection

`--engines semgrep,trivy,osv,gitleaks,hardening,checkov,zizmor` (default all seven). An engine that is not selected is still counted as
applicable-but-not-run, so the numeric score stays withheld.

## Status semantics

- `success`: engine completed normally.
- `partial_failure`: engine returned findings but reported an execution error (for Semgrep: any parse or rule error).
- `unavailable`: executable or required local data is unavailable.
- `timeout`: configured execution deadline exceeded.
- `error`: invalid output or other engine failure.

An unavailable or failed engine reduces coverage and prevents a numeric score.
