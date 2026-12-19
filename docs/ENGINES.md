# Analysis engines

## Semgrep

The first local ruleset is in `rules/semgrep.yml`. Cerbere invokes Semgrep
with a local configuration only; it does not download remote rule packs at
audit time. Findings remain `detected`, never automatically `confirmed`.

The initial rules are deliberately narrow examples for Python SQL string
formatting and shell-enabled subprocess calls. They are not comprehensive
coverage of SQL injection or command injection.

## Trivy

Trivy filesystem scanning is used for dependency vulnerability detection.
The adapter requests offline database operation and does not update the
vulnerability database during an audit. A missing or stale database must be
reported as an engine error/unavailable state, never as "no vulnerabilities".

Production deployments must provision a versioned vulnerability database
out-of-band, record its build timestamp and digest, and define a maximum
acceptable database age. The CLI adapter must not silently fetch a database
from an untrusted repository context.

## Gitleaks

Secret scanning is not yet wired into the audit pipeline. It is a planned
next engine and must redact secret values from output. Until integrated,
reports must state that secret scanning was not performed.

## Status semantics

- `success`: engine completed normally.
- `partial_failure`: engine returned findings but reported an execution error.
- `unavailable`: executable or required local data is unavailable.
- `timeout`: configured execution deadline exceeded.
- `error`: invalid output or other engine failure.

An unavailable or failed engine reduces coverage and prevents a numeric score.
