# Deploying on Supabase + Vercel

## The architecture (and why not "everything on Vercel")

| Piece | Where | Why |
| --- | --- | --- |
| Website and dashboard (Next.js) | **Vercel** | Static/edge hosting, nothing long-running |
| Database and sign-in (GitHub, Google, email) | **Supabase** | Postgres + Auth |
| API (`uvicorn --factory cerbere_flow.server:create_app_from_env`) | **A container host** (Fly.io, Railway, Render, a VM) | ZIP uploads up to 50 MB: Vercel functions cap request bodies at about 4.5 MB |
| Worker (`cerbere-worker`) and scheduler (`grepurpl-scheduler`) | **Same container host, separate processes** | They run Semgrep, Trivy and Gitleaks for minutes; Vercel functions cannot |

The worker analyses untrusted code: keep it on its own container with no secrets beyond the database URL.

## Supabase

1. Create a project. Under **Project Settings > JWT Keys**, make sure **asymmetric signing keys** are enabled
   (the API verifies RS256/ES256 tokens only; legacy shared-secret HS256 projects will be rejected).
2. Apply the migrations with the **direct connection string** (Database > Connection string):
   `psql "$CERBERE_DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/001_audit_storage.sql -f migrations/002_audit_jobs.sql -f migrations/003_public_scans_schedules_inbox.sql -f migrations/004_domain_audits.sql -f migrations/005_ownership_badges.sql -f migrations/006_github_app_installations.sql -f migrations/007_remediation_jobs.sql -f migrations/008_github_user_repositories.sql -f migrations/009_finding_lifecycle.sql`
   Migration 003 turns on row-level security with no policy on every table. Supabase exposes `public`
   tables through its REST API; without this step your audits would be readable with the public anon key.
3. Authentication > Providers: enable GitHub and Google; add your Vercel domain to the redirect URLs.

## API / worker / scheduler environment

| Variable | Value |
| --- | --- |
| `CERBERE_DATABASE_URL` | Supabase direct connection string |
| `CERBERE_OIDC_ISSUER` | `https://<ref>.supabase.co/auth/v1` |
| `CERBERE_OIDC_AUDIENCE` | `authenticated` |
| `CERBERE_OIDC_JWKS_URL` | `https://<ref>.supabase.co/auth/v1/.well-known/jwks.json` |
| `CERBERE_OIDC_TENANT_CLAIM` | `sub` |
| `CERBERE_UPLOAD_DIR` | a directory shared by API and worker |
| `CERBERE_CORS_ORIGINS` | your Vercel URL, e.g. `https://grepurpl.vercel.app` |
| `GREPURPL_IP_SALT` | a long random secret; turns on anonymous public scans |
| `GREPURPL_TRUST_PROXY` | `1` when the host puts the real IP in `X-Forwarded-For` |

## Vercel (frontend)

Set `NEXT_PUBLIC_API_BASE_URL`, `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_ANON_KEY`
(the anon key is public by design; the database is protected by RLS and by the API).

## Not verified in this repository

Everything above follows Supabase's documented behaviour, but it was **not run against a real
Supabase project** (no access from the build sandbox). Do a first end-to-end check with a test project:
sign in, scan, claim, schedule.
