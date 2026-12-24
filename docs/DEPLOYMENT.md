# Deployment

Three roles, deliberately separate:

| Role | Command | Trust level |
| --- | --- | --- |
| API | `uvicorn --factory cerbere_flow.server:create_app_from_env` | Internet-facing; never touches source code |
| Worker | `cerbere-worker --rules rules/semgrep.yml` | Fetches and analyses untrusted source (never executes it) |
| PostgreSQL | managed instance, UTF-8 | Shared state |

Run the worker on its own host or container: no inbound traffic, no secrets other than the database
DSN and an optional read-only `GITHUB_TOKEN`, CPU/memory/time limits, and a read-only image with a
writable temporary directory (`--workspace-dir`). A compromised analyzer must not reach the API
host or other tenants' data.

## Environment

| Variable | Used by | Meaning |
| --- | --- | --- | 
| `CERBERE_ENV` | API | Set to `production` to enforce production secret and proxy configuration checks |
| `CERBERE_DATABASE_URL` | API, worker | PostgreSQL DSN |
| `CERBERE_OIDC_ISSUER`, `CERBERE_OIDC_AUDIENCE`, `CERBERE_OIDC_JWKS_URL` | API | Token verification (required) |
| `CERBERE_OIDC_TENANT_CLAIM` | API | Claim holding the tenant id (default `tenant_id`) |
| `CERBERE_UPLOAD_DIR` | API | Enables ZIP upload; must be shared with the worker (mode `0700`) |
| `CERBERE_CORS_ORIGINS` | API | Comma-separated explicit origins (`*` is refused) |
| `GITHUB_TOKEN` | worker | Optional, read-only token that raises the GitHub API rate limit |
| `GREPURPL_TRIVY_MAX_DB_AGE_HOURS` | worker | Maximum permitted offline Trivy database age (default 72 hours) |
| `GREPURPL_TRUST_PROXY` | API | Enable forwarded-IP parsing only when the immediate peer is trusted |
| `GREPURPL_TRUSTED_PROXY_CIDRS` | API | Comma-separated CIDRs of trusted reverse proxies; required when proxy trust is enabled |
| `CERBERE_TRIVY_CACHE_DIR` | worker | Offline Trivy vulnerability database |
| `CERBERE_GITHUB_TOKEN` | `cerbere-fix --open-pr` | Token allowed to push a branch and open a PR |

## First run

```bash
pip install ".[server]"
psql "$CERBERE_DATABASE_URL" -f migrations/001_audit_storage.sql -f migrations/002_audit_jobs.sql
cerbere-worker --rules rules/semgrep.yml &
uvicorn --factory cerbere_flow.server:create_app_from_env --host 127.0.0.1 --port 8000
```

Put a TLS-terminating gateway with rate limiting in front of the API. The uploads directory and
the worker's workspace directory should be on encrypted storage with a retention policy.
