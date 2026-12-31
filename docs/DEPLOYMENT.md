# Deployment

Four roles, deliberately separate:

| Role | Command | Trust level |
| --- | --- | --- |
| API | `uvicorn --factory cerbere_flow.server:create_app_from_env` | Internet-facing; never touches source code |
| Audit worker | `cerbere-worker --rules rules/semgrep.yml` | Fetches and analyses untrusted source (never executes it) |
| Remediation worker | `grepurpl-remediation-worker --rules rules/semgrep.yml` | Fetches repositories, verifies dependency patches and opens draft PRs |
| PostgreSQL | managed instance, UTF-8 | Shared state |

Run both workers as separate background processes with no inbound listener. The audit worker needs the database DSN, optional read-only GITHUB_TOKEN and Trivy cache; it must not receive GitHub App write credentials. The remediation worker additionally needs GITHUB_APP_ID, GITHUB_APP_PRIVATE_KEY and GITHUB_APP_SLUG so it can mint short-lived installation tokens and open draft PRs. Do not pass OIDC secrets, API signing keys, IP salts, cloud credentials or customer environment variables to either worker. Keep the remediation worker isolated because it has repository write authority.

The supplied Compose workers apply a read-only root filesystem, non-root user, dropped Linux capabilities, no-new-privileges, PID/memory/CPU/file-descriptor limits, and bounded noexec temporary filesystems. These controls reduce impact; they do not create a complete hostile-code sandbox. For production, additionally use a dedicated rootless runtime or microVM/gVisor, seccomp plus AppArmor/SELinux, process-tree and wall-clock enforcement, encrypted ephemeral workspaces, and a host firewall that restricts egress to the database and explicitly required source/registry endpoints. Do not mount the Docker socket. Both workers perform static analysis only and never execute repository code; only the remediation worker has GitHub App credentials to write verified changes to a new branch and open a draft PR.

The Compose file is for local development: database and API ports bind to loopback. Do not deploy its development credentials to a public host.

## Environment

| Variable | Used by | Meaning |
| --- | --- | --- |
| `CERBERE_ENV` | API | Set to `production` to enforce production secret and proxy configuration checks |
| `CERBERE_DATABASE_URL` | API, worker | PostgreSQL DSN |
| `GREPURPL_SIGNING_KEY_FILE` | API | Ed25519 private PEM key used to sign badge proof envelopes |
| `GREPURPL_SIGNING_PUBLIC_KEY_FILE` | API | Matching Ed25519 public PEM key served for independent verification |
| `CERBERE_OIDC_ISSUER`, `CERBERE_OIDC_AUDIENCE`, `CERBERE_OIDC_JWKS_URL` | API | Token verification (required) |
| `CERBERE_OIDC_TENANT_CLAIM` | API | Claim holding the tenant id (default `tenant_id`) |
| `CERBERE_UPLOAD_DIR` | API | Enables ZIP upload; must be shared with the worker (mode `0700`) |
| `CERBERE_CORS_ORIGINS` | API | Comma-separated explicit origins (`*` is refused) |
| `GITHUB_TOKEN` | worker | Optional, read-only token that raises the GitHub API rate limit |
| `GITHUB_APP_ID` | API, remediation worker | Numeric GitHub App ID used to sign App JWTs |
| `GITHUB_APP_PRIVATE_KEY` | API, remediation worker | GitHub App private key PEM; store as a secret and encode newlines as `\\n` if required by the host |
| `GITHUB_APP_SLUG` | API, remediation worker | GitHub App slug used to resolve installations |
| `GREPURPL_RULES_PATH` | remediation worker | Path to the checked-in remediation ruleset |
| `GREPURPL_FRONTEND_URL` | API | HTTPS frontend origin used after GitHub's installation callback |
| `GREPURPL_TRIVY_MAX_DB_AGE_HOURS` | worker | Maximum permitted offline Trivy database age (default 72 hours) |
| `GREPURPL_TRUST_PROXY` | API | Enable forwarded-IP parsing only when the immediate peer is trusted |
| `GREPURPL_TRUSTED_PROXY_CIDRS` | API | Comma-separated CIDRs of trusted reverse proxies; required when proxy trust is enabled |
| `CERBERE_TRIVY_CACHE_DIR` | worker | Offline Trivy vulnerability database |
| `CERBERE_GITHUB_TOKEN` | `cerbere-fix --open-pr` | Token allowed to push a branch and open a PR |

## First run

```bash
pip install ".[server]"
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
cerbere-worker --rules rules/semgrep.yml &
grepurpl-remediation-worker --rules rules/semgrep.yml &
uvicorn --factory cerbere_flow.server:create_app_from_env --host 127.0.0.1 --port 8000
```

Deploy `grepurpl-remediation-worker` as a separate Render Background Worker using the same repository and branch as the API. Use start command `grepurpl-remediation-worker --rules rules/semgrep.yml --workspace-dir /tmp/grepurpl-workspaces`. Set `CERBERE_DATABASE_URL`, `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY`, and `GITHUB_APP_SLUG`; provide the same rules file, scanner binaries/cache required by the selected engines, and a writable ephemeral workspace. Do not expose an HTTP port. Apply migration 007 before enabling asynchronous remediation. The API returns HTTP 202 with a job ID; the authenticated dashboard polls the actor-scoped job endpoint.

For GitHub App draft-PR support, configure the GitHub App **Setup URL** to `https://YOUR_API_HOST/v1/github/app/callback` and enable redirect-on-update. The callback is one-time-state protected and verifies that the returned installation belongs to the audited repository owner. Configure `GREPURPL_FRONTEND_URL` with the HTTPS frontend origin. Apply migration 006 before enabling the feature. Do not configure a fixed `GITHUB_APP_INSTALLATION_ID`: GrePurpl resolves the installation from each repository at request time.

Put a TLS-terminating gateway with rate limiting in front of the API. The uploads directory and the worker's workspace directory should be on encrypted storage with a retention policy.

When CERBERE_ENV=production, startup rejects common development database passwords, non-HTTPS OIDC endpoints, weak configured IP salts, and proxy trust without valid trusted CIDRs. Trivy's binary version and database version/update timestamps are retained in each audit; before-and-after verification refuses to compare different Trivy database snapshots. Refresh or rebuild the offline database at least every 72 hours, and sooner if Trivy's NextUpdate timestamp requires it.


## Dynamic runner preflight

The opt-in dynamic validation runner now queries Docker SecurityOptions before
launch and refuses to start a harness unless the selected daemon reports
rootless mode. This check is fail-closed, but it does not provision the daemon,
prove host egress policy, or replace runtime/host review. Keep dynamic validation
disabled until the complete Phase 1 deployment gates in
[Production readiness](PRODUCTION-READINESS.md) have been tested.


## Domain ownership and badge deployment gates

The API and worker must be able to reach `cloudflare-dns.com` over HTTPS, verified public domains over HTTPS, `api.github.com`, and `raw.githubusercontent.com`. The worker must retain its existing host-level egress restrictions; never treat DNS preflight as an SSRF boundary. Validate both TXT and `/.well-known/` challenges against a real PostgreSQL instance, including ownership loss between queueing and worker execution. The dashboard does not yet provide the ownership flow. Put shared rate limits on `/v1/ownership/verify`, `/v1/badges`, `/v1/badges/{id}` and `/v1/badges/{id}.svg` before public launch. Configure both signing-key paths and publish the matching public key out of band as well as through the API endpoint.

## Connecting GitHub (repository picker and draft PRs)

1. Apply `migrations/008_github_user_repositories.sql`.
2. In the GitHub App settings:
   - Callback URL and Setup URL: `https://YOUR-API/v1/github/app/callback`. If "Request user authorization (OAuth) during installation" is enabled, only the Callback URL applies.
   - Generate a client secret.
   - Repository permissions: Contents read and write, Pull requests read and write, Metadata read.
3. On the API set `GITHUB_APP_CLIENT_ID`, `GITHUB_APP_CLIENT_SECRET` and `GREPURPL_FRONTEND_URL`.
4. Optional, to start workers at once instead of waiting for cron: `GREPURPL_ACTIONS_TOKEN` (fine-grained token, Actions read and write on this repository only) and `GREPURPL_ACTIONS_REPOSITORY=owner/name`.
5. To scan private repositories the audit worker also receives `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY` and `GITHUB_APP_SLUG`. This replaces the earlier rule that it holds no App credentials: it only requests read-only, single-repository tokens, but the private key itself is powerful. Remove those three variables to keep the worker public-only.

Repository access expires after 7 days; "Sync repositories" renews it.

## Security Events lifecycle

Apply `migrations/009_finding_lifecycle.sql` before deploying the API and dashboard versions that use the actor-wide Findings endpoint. The migration creates `finding_states`, linked to normalized findings and cascaded on finding deletion. The API exposes `GET /v1/findings` with server-side filters, totals and pagination, plus `PATCH /v1/audits/{audit_id}/findings/{finding_id}/lifecycle` for `open`, `fixed` and `ignored` states. Ignoring requires a reason. A user-marked `fixed` state is a workflow assertion, not independent verification; only a later compatible re-audit can establish scanner-level resolution.
