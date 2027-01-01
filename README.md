<p align="center">
  <img src="Assets/Logo%20Icon.png" alt="grepurpl logo" width="112" />
</p>

<h1 align="center">grepurpl</h1>

<p align="center">
  <strong>Security findings you can inspect. Fixes you can verify.</strong>
</p>

<p align="center">
  Evidence-driven security assessment for software repositories — from static detection to controlled validation and before/after remediation proof.
</p>

<p align="center">
  <a href="https://github.com/christopherdikesa/grepurpl/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/christopherdikesa/grepurpl/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/christopherdikesa/grepurpl/actions/workflows/frontend.yml"><img alt="Frontend CI" src="https://github.com/christopherdikesa/grepurpl/actions/workflows/frontend.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/christopherdikesa/grepurpl/actions/workflows/grepurpl-security.yml"><img alt="Security workflow" src="https://github.com/christopherdikesa/grepurpl/actions/workflows/grepurpl-security.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/christopherdikesa/grepurpl/actions/workflows/release-sbom.yml"><img alt="Release SBOM" src="https://github.com/christopherdikesa/grepurpl/actions/workflows/release-sbom.yml/badge.svg?branch=main"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white">
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue.svg"></a>
  <a href="https://github.com/christopherdikesa/grepurpl/releases"><img alt="GitHub release" src="https://img.shields.io/github/v/release/christopherdikesa/grepurpl?include_prereleases"></a>
</p>

---

## The problem

Security scanners produce alerts. Teams still need to understand what was inspected, whether a finding is actionable, what remains after a fix, and whether a change introduced new risk.

grepurpl is built around an evidence-first workflow:

1. **Inspect** a repository snapshot without running its code.
2. **Record** findings with scanner identity, source revision, file location and evidence fingerprints.
3. **Fix** supported dependency issues through a reviewable patch.
4. **Re-scan** the changed snapshot with the same checks.
5. **Compare** what disappeared, what remains and what was introduced.

A clean scan is not proof that software is secure. A static finding is not automatically a confirmed vulnerability. grepurpl reports coverage and uncertainty instead of hiding them behind a score.

## What is implemented

| Capability | Current state |
| --- | --- |
| Public GitHub repository ingestion pinned to a commit | Available |
| ZIP and local-folder ingestion with archive/path protections | Available |
| Static analysis using local Semgrep rules | Available for selected Python, JavaScript, TypeScript, Go, Java, PHP, Ruby, Rust and C# patterns |
| Dependency vulnerability analysis | Trivy and OSV-Scanner, each using a freshness-checked offline database |
| Secret detection | Gitleaks; secret values are redacted and discarded |
| GitHub Actions security | Zizmor audits local workflow/action definitions; online metadata checks require a read-only GitHub token |
| Configuration hardening | Built-in checks plus Checkov IaC policies for supported Terraform, Kubernetes, Docker and cloud configuration |
| External domain assessment | Initial-response TLS, HTTP headers/cookies and bounded OWASP ZAP passive baseline spider; requires operator-enforced worker egress policy |
| Normalised evidence and stable finding fingerprints | Available |
| Before/after comparison | Available; refuses incomplete or incompatible comparisons |
| Audit API, PostgreSQL queue and worker | Available |
| Dependency remediation | Pinned Python dependency updates with re-audit; supported draft PR flow |
| Dynamic validation | Experimental control harness only; does not confirm customer findings |
| Hosted dashboard and platform workflows | Present; production identity, worker isolation and operations still require deployment hardening |
| Security Events: actor-wide server pagination, lifecycle states and reviewed rule guidance | Available after applying migration 009 |
| Canonical report provenance and Ed25519 signing/verification CLI | Available; operator-managed key required |
| SPDX 2.3 installed-Python-environment SBOM | Available; does not cover OS/container/source files |
| Full end-to-end provenance and container/source SBOM | Not yet complete |

The distribution and compatibility namespaces remain `cerbere-flow`, `cerbere_flow` and `cerbere-*`. The product/repository brand is **grepurpl**.

## Quality and supply-chain evidence

A labelled regression corpus measures selected Semgrep rules per rule, including
TP/FP/FN/TN, precision, recall, false-positive/negative rates, runtime and
indeterminate cases:

```bash
grepurpl-benchmark --manifest benchmarks/manifest.jsonl --root . --rules rules/semgrep.yml --output benchmark-report.json
```

The benchmark is deliberately small and is not a real-world accuracy guarantee.
For reports, grepurpl can generate canonical provenance and sign it with an
operator-managed Ed25519 key. It can also generate an SPDX 2.3 inventory of the
installed Python environment. See [GitHub Actions integration](docs/GITHUB-ACTION.md)
and [production readiness gates](docs/PRODUCTION-READINESS.md).

## How verification works

Run the same audit configuration against the baseline and candidate snapshots:

```bash
cerbere-audit --path ./app --output before.json
# Apply and review your fix.
cerbere-audit --path ./app-fixed --output after.json
cerbere-compare before.json after.json
```

Example output:

```json
{
  "status": "partially_verified",
  "baseline_findings": 5,
  "resolved_findings": 3,
  "remaining_findings": 2,
  "introduced_findings": 0,
  "effectiveness_percent": 60.0
}
```

The percentage is the share of baseline findings no longer reported by the same completed checks. It is **not** a measure of how secure the application is. If rule packs, engines or coverage differ, the comparison is withheld.

## Quick start

Requires Python 3.11 or newer.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev,mcp]"
pytest
ruff check .
mypy src
```

Install the scanner binaries separately:

- [Semgrep](https://semgrep.dev)
- [Trivy](https://trivy.dev)
- [Gitleaks](https://github.com/gitleaks/gitleaks) (8.19+)
- [Checkov](https://www.checkov.io/) (3.4.18 in the worker image)
- [OSV-Scanner](https://github.com/google/osv-scanner) (2.8.1 in the worker image)
- [Zizmor](https://github.com/zizmorcore/zizmor) (1.33.1 in the worker image)
- [OWASP ZAP](https://www.zaproxy.org/) (2.17.1, passive domain assessment)

Trivy must use a provisioned offline vulnerability database. Configure its cache:

```bash
export CERBERE_TRIVY_CACHE_DIR=/opt/trivy-cache
export GREPURPL_OSV_CACHE_DIR=/opt/osv-db
export OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/opt/osv-db
export GITHUB_TOKEN=ghp_... # optional, read-only token for online Zizmor checks
export GREPURPL_ZIZMOR_ONLINE=1

# Optional AI code review / code-patch proposals (opt-in)
export DEEPSEEK_API_KEY=... # server-side secret; never expose to the frontend
export GREPURPL_AI_PROVIDER=deepseek
export GREPURPL_AI_MODEL=deepseek-chat
```

DeepSeek review is opt-in via the `ai_review` engine and sends selected source files
to DeepSeek after common secret redaction. The code-patch proposal module is currently
a guarded backend primitive; it does not yet create PRs or verify fixes. See
[Fix agent](docs/FIX-AGENT.md) for its exact limits.

### Audit a repository

```bash
# Public GitHub repository
cerbere-audit https://github.com/OWNER/REPOSITORY --output report.json

# ZIP archive
cerbere-audit --zip app.zip --output report.json

# Local directory
cerbere-audit --path ./my-project --output report.json

# Select engines
cerbere-audit --path ./my-project --engines semgrep,gitleaks
```

Run from the repository root to use `rules/semgrep.yml`, or pass a rules file with `--rules`.

| Exit code | Meaning |
| ---: | --- |
| `0` | Audit completed and assessment is score-ready |
| `2` | Report exists, but coverage is incomplete or signals remain unresolved |
| `1` | Audit could not be completed |

### Try the bundled example

```bash
cerbere-audit --path examples/vulnerable-app --engines semgrep --output before.json
cerbere-audit --path examples/partially-fixed-app --engines semgrep --output after.json
cerbere-compare before.json after.json
```

## Run the API and worker

Install server dependencies and apply the database migrations:

```bash
python -m pip install -e ".[server]"
psql "$CERBERE_DATABASE_URL" \
  -f migrations/001_audit_storage.sql \
  -f migrations/002_audit_jobs.sql \
  -f migrations/003_public_scans_schedules_inbox.sql \
  -f migrations/004_domain_audits.sql \
  -f migrations/005_ownership_badges.sql \
  -f migrations/006_github_app_installations.sql \
  -f migrations/007_remediation_jobs.sql \
  -f migrations/008_github_user_repositories.sql \
  -f migrations/009_finding_lifecycle.sql
```

Start the worker and API as separate processes:

```bash
cerbere-worker --rules rules/semgrep.yml
grepurpl-remediation-worker --rules rules/semgrep.yml
uvicorn --factory cerbere_flow.server:create_app_from_env
```

Submit and retrieve an audit:

```bash
curl -X POST "$API/v1/audits" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"repository_url":"https://github.com/OWNER/REPO"}'

curl "$API/v1/audits/$ID" -H "Authorization: Bearer $TOKEN"
```

For local development, `docker compose up --build` starts PostgreSQL, API, worker and scheduler. It uses development credentials and is **not a production deployment template**. To run the GitHub remediation worker locally, set `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY` and `GITHUB_APP_SLUG`, apply migration 007, then run `docker compose --profile github-remediation up --build`.

## Domain ownership and public audit badges

Domain and combined audits require a verified ownership claim; the consent checkbox is not proof of control. Create a claim with `POST /v1/ownership`, publish the returned TXT record at `_grepurpl-challenge.example.com` or the exact-host `/.well-known/grepurpl-verify.txt` file, then call `POST /v1/ownership/verify`. The worker repeats this check immediately before every domain scan. GitHub repository badges use a `.grepurpl-verify` file in the default branch.

Badges are generated dynamically at `/v1/badges/{id}.svg`; the linked proof page reports scope, date, engine status and finding counters without exposing finding details. A clean badge is not a security certification. Configure `GREPURPL_SIGNING_KEY_FILE` and `GREPURPL_SIGNING_PUBLIC_KEY_FILE` to sign proof envelopes and publish the matching public key at `/v1/badges/public-key.pem`.

**Before public deployment:** apply migrations 004 and 005 to PostgreSQL; the dashboard does not yet expose ownership verification; API and worker need outbound access to `cloudflare-dns.com`, verified domains, `api.github.com` and `raw.githubusercontent.com`; test both DNS TXT and well-known-file flows against real PostgreSQL; add gateway-level rate limits to badge and verification routes. Combined repository+domain audits do not currently feed badges. Scheduled refresh is available for repository scans; domain badges need a manual re-scan until domain scheduling is added. If any required engine (including ZAP) fails, the badge must show an incomplete state.

## Security model and limitations

- Repository source, manifests, archives and metadata are untrusted input.
- Static analysis does not run repository code, build scripts, package hooks or tests.
- ZIP extraction rejects traversal and applies limits to bytes actually decompressed.
- Secret values are redacted by Gitleaks and are not retained in findings.
- Semgrep uses the checked-in ruleset; audit-time remote rule downloads are not required.
- Missing or stale Trivy data is an engine failure, never a clean vulnerability result.
- The dynamic SQL harness exercises Cerbere-owned vulnerable/fixed controls. It does **not** validate customer application code and cannot mark customer findings confirmed.
- Docker flags are defense in depth, not a complete sandbox. Production workers still require a dedicated rootless runtime or microVM/gVisor, host-level egress controls, mandatory access controls, ephemeral per-job isolation and tested cleanup.
- Remediation currently targets supported pinned Python dependency updates; it is not a general-purpose code repair agent.
- Signed provenance, SBOM publication, full production tenant lifecycle and billing are not represented as completed capabilities. GitHub App draft-PR creation requires the installation callback and environment setup described in the deployment guide.

Read the [sandbox threat model](docs/SANDBOX-THREAT-MODEL.md) and [production readiness gates](docs/PRODUCTION-READINESS.md) before deploying with untrusted repositories.

## Documentation

| Document | Description |
| --- | --- |
| [Architecture](docs/ARCHITECTURE.md) | Components and trust boundaries |
| [API](docs/API.md) | HTTP API contract |
| [Deployment](docs/DEPLOYMENT.md) | Roles, environment and deployment guidance |
| [Docker](docs/DOCKER.md) | Local container workflow |
| [Engines](docs/ENGINES.md) | Scanner adapters and coverage |
| [Scoring](docs/SCORING.md) | Assessment and score semantics |
| [Remediation](docs/REMEDIATION.md) | Before/after verification contract |
| [Fix agent](docs/FIX-AGENT.md) | Supported automated dependency updates |
| [Sandbox threat model](docs/SANDBOX-THREAT-MODEL.md) | Attacker model and required isolation |
| [Dynamic validation runbook](docs/DYNAMIC-VALIDATION-RUNBOOK.md) | Experimental harness and rollout gates |
| [Validation policy](docs/VALIDATION.md) | Finding lifecycle and benchmark requirements |
| [Production readiness](docs/PRODUCTION-READINESS.md) | Six engineering phases and release gates |
| [Roadmap](docs/ROADMAP.md) | Product direction |
| [Benchmark corpus](benchmarks/README.md) | Fixture and evaluation policy |
| [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) | Project policies |

## Contributing

Issues and pull requests are welcome. Security vulnerabilities should be reported privately; see [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
