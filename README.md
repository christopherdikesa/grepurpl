# grepurpl

**Evidence-driven static security audits — with a before/after record of what disappeared, what remains and what was introduced.**

Point grepurpl at a GitHub repository, a ZIP upload or a local folder. It inspects the
source **without ever running it**, reports security signals with traceable evidence, and —
once you have fixed your code — re-audits it and tells you *how many* of the original findings
are really gone, and whether the fix introduced new ones.

```text
$ cerbere-audit --zip my-app.zip --output before.json
$ cerbere-audit --zip my-app-fixed.zip --output after.json
$ cerbere-compare before.json after.json
{
  "status": "partially_verified",
  "baseline_findings": 5,
  "resolved_findings": 3,
  "remaining_findings": 2,
  "introduced_findings": 0,
  "effectiveness_percent": 60.0
}
```

> **Non-negotiable principle.** A clean scan is not proof that software is secure, and a scanner
> finding is not automatically a confirmed vulnerability. grepurpl always shows what it
> inspected, what it did **not** inspect, which checks failed or were skipped, and how each
> conclusion was reached. See [Scoring](docs/SCORING.md).

## What it does today (v0.6.0)

| Capability | Status |
| --- | --- |
| Audit a **public GitHub repo** (pinned to an immutable commit SHA) | ✅ |
| Audit an **uploaded ZIP** (zip-slip, zip-bomb, symlink protection) | ✅ new in 0.2 |
| Audit a **local folder** (isolated copy, symlinks never followed) | ✅ new in 0.2 |
| Static analysis with local Semgrep rules for selected Python, JavaScript and TypeScript patterns (SQL injection, command injection, dynamic evaluation, unsafe deserialization, raw HTML, SSRF signals and disabled TLS verification) | ✅ |
| Dependency vulnerabilities via Trivy (offline database) | ✅ |
| **Hard-coded secrets** via Gitleaks — values redacted at the source, never stored | ✅ new in 0.3 |
| Normalised findings: scanner, version, commit/digest, file, line, CWE, evidence hash, stable fingerprint | ✅ |
| **Before/after fix verification** with separate fully verified, partially verified, regression and non-comparable states | ✅ |
| **Audit API + PostgreSQL queue + worker** (GitHub link or ZIP upload, per-tenant isolation) | ✅ new in 0.4 |
| **Pinned Python dependency updates** with re-audit comparison and supported draft PRs | ✅ new in 0.4 |
| Explicit engine, per-language and per-rule execution coverage; incomplete audits withhold the numeric score | ✅ |
| Dynamic "break it" validation, private repos, auto-fix PRs, hosted dashboard and subscription | 🛣️ see the [Roadmap](docs/ROADMAP.md) |

The repository/product brand is grepurpl. The Python distribution, import namespace and legacy CLI entry points retain the compatibility names `cerbere-flow`, `cerbere_flow` and `cerbere-*`.

## Quick start

Requires Python 3.11+.

```bash
python -m venv .venv && source .venv/bin/activate
python -m pip install -e ".[dev]"      # installs Semgrep too
pytest && ruff check . && mypy src
```

Install [Trivy](https://trivy.dev) and [Gitleaks](https://github.com/gitleaks/gitleaks) separately
(any version of Gitleaks >= 8.19, which provides the `dir` command), and provision Trivy's
vulnerability database out of band, then point Cerbere at it:

```bash
export CERBERE_TRIVY_CACHE_DIR=/opt/trivy-cache   # where the offline DB lives
export GITHUB_TOKEN=ghp_...                        # optional, raises the GitHub API rate limit
```

### Run an audit

```bash
cerbere-audit https://github.com/OWNER/REPOSITORY --output report.json   # public GitHub repo
cerbere-audit --zip app.zip --output report.json                         # uploaded archive
cerbere-audit --path ./my-project --output report.json                   # local folder
cerbere-audit --path ./my-project --engines semgrep,gitleaks             # choose engines
```

Run from the repository root (the default ruleset is `rules/semgrep.yml`), or pass `--rules`.

| Exit code | Meaning |
| ---: | --- |
| 0 | Audit completed and the assessment is score-ready |
| 2 | Report produced, but incomplete coverage or unresolved signals (numeric score withheld) |
| 1 | The audit could not be completed (bad input, network error, …) |

### Verify a fix

```bash
cerbere-audit --path ./app          --output before.json
# ... fix the code ...
cerbere-audit --path ./app-fixed    --output after.json
cerbere-compare before.json after.json
```

`cerbere-compare` only produces a percentage when both audits used **the same rule pack**, the
same engines, and every engine completed. Otherwise it answers `not_comparable` — a scanner that
crashed after your fix must never look like a perfect fix. Details: [Remediation verification](docs/REMEDIATION.md).

Try it on the bundled examples:

```bash
cerbere-audit --path examples/vulnerable-app       --engines semgrep --output before.json
cerbere-audit --path examples/partially-fixed-app  --engines semgrep --output partial.json
cerbere-compare before.json partial.json     # 3 of 5 findings resolved -> 60 %
```

## Run the platform (API + worker)

Users submit a GitHub link or a ZIP; a worker audits it; they read the report.

```bash
pip install ".[server]"
psql "$CERBERE_DATABASE_URL" -f migrations/001_audit_storage.sql -f migrations/002_audit_jobs.sql
cerbere-worker --rules rules/semgrep.yml &                                   # runs the audits
uvicorn --factory cerbere_flow.server:create_app_from_env                    # serves the API

curl -X POST $API/v1/audits -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
     -d '{"repository_url": "https://github.com/OWNER/REPO"}'                # 202 queued
curl $API/v1/audits/$ID -H "Authorization: Bearer $TOKEN"                    # report when done
```

See [API](docs/API.md), [Deployment](docs/DEPLOYMENT.md) and [Persistence](docs/PERSISTENCE.md).
The API never runs scanners inside a request, never trusts a client-supplied identity, and keeps
each tenant's audits invisible to the others.

## Run everything with Docker

`docker compose up --build` starts the database, API, worker and scheduler with all engines installed
(needed on Windows, where Semgrep does not run). See [Docker](docs/DOCKER.md).

## Platform features

Anonymous public scans, scheduled scans, four SecOps agents with an inbox, and an MCP server so your
coding agent can audit code locally. See [Platform features](docs/PLATFORM.md) and
[Supabase + Vercel deployment](docs/SUPABASE-VERCEL.md).

## Fix and prove

```bash
cerbere-fix --path ./my-app --patch-out fix.patch   # propose + re-audit + verify, files untouched
cerbere-fix https://github.com/OWNER/REPO --open-pr # draft PR, only if the fix is verified
```

Today it upgrades vulnerable Python dependencies pinned in `requirements*.txt`. A change is
offered only when a second audit (same rules, same engines) no longer reports the vulnerability and
introduces nothing new. See [Fix agent](docs/FIX-AGENT.md).

## Safety boundaries

- Source code, build scripts, package hooks and tests are **never executed**.
- Only canonical public `https://github.com/OWNER/REPO` URLs are accepted (SSRF boundary).
- ZIP uploads: path traversal is rejected, symlinks/encrypted entries are skipped, limits apply to
  the bytes *actually* decompressed.
- Secret values are redacted by Gitleaks itself and discarded by Cerbere: reports contain the rule, file
  and line only. Never commit reports of a real audit to a public place anyway.
- Analyzers run with a minimal environment (no inherited tokens or credentials).
- Semgrep uses the checked-in local ruleset — no remote rule downloads at audit time.
- A missing or stale Trivy database is reported as a failure, never as "no vulnerabilities".
- Production deployments must run analyzers in disposable, resource-limited, network-isolated workers.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Source ingestion: GitHub, ZIP, folder](docs/REPOSITORY-INGESTION.md)
- [Analysis engines](docs/ENGINES.md)
- [Scoring contract](docs/SCORING.md)
- [Remediation verification (the "% effective" proof)](docs/REMEDIATION.md)
- [API](docs/API.md) · [Deployment](docs/DEPLOYMENT.md) · [Persistence](docs/PERSISTENCE.md)
- [Fix agent](docs/FIX-AGENT.md) · [Sandbox threat model](docs/SANDBOX-THREAT-MODEL.md) · [Dynamic validation runbook](docs/DYNAMIC-VALIDATION-RUNBOOK.md)
- [Validation and benchmark policy](docs/VALIDATION.md)
- [Roadmap: from CLI to hosted service](docs/ROADMAP.md)
- [Benchmark corpus](benchmarks/README.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## About the percentages

Two numbers exist, and they mean different things:

1. **Fix effectiveness (%)** — share of baseline findings no longer reported by the *same*
   checks. Reproducible and verifiable today.
2. **Observed-risk score (`observed-risk-v0.1`)** — experimental and internal-only. Its weights are
   provisional engineering defaults, not CVSS, not a compliance result and not a validated security
   grade. It must not be shown publicly until calibrated on an independently labelled benchmark.

Neither means "your code is X % secure".

## Security

Please do not report vulnerabilities in public issues. See [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
