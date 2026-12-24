# Changelog

## 0.5.2

### Added
- `Dockerfile` and `docker-compose.yml`: database, API, worker and scheduler with Semgrep, Gitleaks and Trivy.
- `examples/vulnerable-demo`: a deliberately vulnerable app with the list of findings the scanner must report.

### Fixed
- The public scan result now lists which engines actually ran. Zero findings from engines that could
  not run is shown as "NOT a clean result" instead of "0 findings".
- Tool versions no longer include the "Version:" label.

## 0.5.1

### Changed
- The landing and login pages are now the original hand-made grepurpl site, served byte-for-byte
  (`frontend/site-original`, checksum-verified); the earlier React re-creation was removed.
- `wire.js` connects that site to the real scan, Supabase sign-in and ZIP upload without editing it.
- Dashboard and content pages reuse the site's fonts, colours and mascots; one shared session.

## 0.5.0 (grepurpl)

### Added
- Anonymous public scans with rate limits and salted-hash traction counters; claim-after-sign-in.
- Scheduled scans (`/v1/schedules`, `grepurpl-scheduler`) and audit diffs.
- Four SecOps agents (Red, Blue, Green, Yellow) and an inbox with deterministic routing.
- MCP server `grepurpl-mcp` (audit, fix planning, comparison, agent briefs) with a root sandbox.
- Migration 003 with row-level security on every table (required on Supabase).
- Frontend: Supabase sign-in (GitHub, Google, email), live scan on the landing page, working dashboard
  (audits, ZIP upload, schedules, inbox), audit detail, Pricing, Docs, Evals, Benchmarks, comparisons.
- Docs: Supabase + Vercel deployment, platform features.

### Fixed
- The global cap on anonymous scans was not atomic under concurrency.
- The reserved anonymous owner id can no longer be impersonated by a token.

## 0.4.0

### Added
- Audit job queue: migration `002_audit_jobs.sql` (queued/running/completed/failed), atomic
  per-actor quota, `FOR UPDATE SKIP LOCKED` claiming, stale-job recovery.
- API: `POST /v1/audits`, `POST /v1/audits/zip` (bounded, magic-byte-checked, `0600` storage),
  `GET /v1/audits`, job states on `GET /v1/audits/{id}`, explicit-origin CORS.
- `cerbere-worker` (queue consumer) and `cerbere_flow.server:create_app_from_env` (production
  entry point configured by environment).
- Dependency fix agent (`cerbere-fix`): deterministic requirements.txt upgrades, isolated re-audit,
  per-fix verification, unified diff, honest PR body; draft pull-request publisher.
- Trivy findings now carry package, installed version and fixed versions.
- Integration tests on a real PostgreSQL (concurrency, quotas, tenant isolation, recovery) and a
  full upload -> queue -> worker -> report test.

### Fixed
- `cerbere-compare` rejected every real report: audits emit schema 2, compare accepted only schema 1.
- `compare_reports` required lists and failed on in-memory reports (tuples).
- Findings were sorted by severity alphabetically (critical, high, info, low, medium).
- Harness control results were named `confirmed`; they are now `control_verified` /
  `control_not_reproduced` and tagged `kind="harness_control"` so they can never be mistaken for a
  confirmed customer finding.
- ruff (39 errors) and mypy (2 errors) failures; root `.gitignore` and `.gitattributes`
  (LF normalisation); ESLint no longer lints `.next/`.
- The fixer preserves CRLF line endings instead of rewriting whole files.

### Changed
- Version 0.4.0; API version string follows the package version.

## 0.3.0

### Added
- Gitleaks secret-scanning engine (`--engines semgrep,trivy,gitleaks`, default all three).
  Secret values are redacted at the source and discarded; findings carry a secret-free fingerprint
  so leaks participate in `cerbere-compare`.
- Real-binary integration tests for Gitleaks (skipped when the binary is absent); CI installs a
  pinned, checksum-verified Gitleaks.

### Changed
- Default engine set now includes Gitleaks; a missing Gitleaks keeps the numeric score withheld
  (status `unavailable`), like a missing Trivy.
- Internal: shared subprocess runner for object- and array-shaped JSON output.

## 0.2.0

### Added
- ZIP archive ingestion (`--zip`) with zip-slip, zip-bomb, symlink and encrypted-entry protection.
- Local folder audits (`--path`) through an isolated, symlink-free copy.
- `cerbere-compare`: before/after remediation verification with an effectiveness percentage.
- `--engines` to choose engines; a deselected engine keeps the numeric score withheld.
- Stable finding `fingerprint` in evidence; report `schema_version` and `rules_digest`.
- Four Semgrep rules: `eval`/`exec`, `pickle`, `yaml.load`, `requests(verify=False)`.
- `GITHUB_TOKEN` support to raise the GitHub API rate limit; `CERBERE_TRIVY_CACHE_DIR`.
- Rule benchmark test that runs the real Semgrep against positive/negative fixtures.

### Fixed
- Semgrep/Trivy installed in a virtualenv were reported as "unavailable" because analyzers were
  looked up with a hard-coded minimal `PATH`.
- The SQL rule did not detect its own vulnerable fixture (query built in a variable, f-strings).
- Finding ids contained the random temporary workspace path, so reports were not reproducible;
  file paths are now repository-relative.
- Trivy: the same CVE in two manifests produced duplicate ids and crashed scoring; a clean scan with
  no `Results` key was misreported as an error.
- Semgrep parse/rule errors are now a `partial_failure` instead of `success`.
- Tool versions were always recorded as `unknown`; they are now detected.
- GitHub HTTP errors (rate limit, renamed or missing repo) raised raw tracebacks; they are now clear
  messages with hints.
- Trivy could not find an out-of-band database because `HOME` was forced to `/tmp`.
