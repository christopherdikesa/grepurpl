# API

Cerbere's HTTP API queues audits and serves their results. It never runs scanners inside an
HTTP request: submissions are queued in PostgreSQL and executed by a separate worker.

## Authentication boundary

The API defaults to rejecting all protected requests. For an OIDC provider, build a verified tenant dependency and inject it into the app:

```python
from cerbere_flow.auth import create_oidc_actor_dependency
from cerbere_flow.api import create_app

actor_dependency = create_oidc_actor_dependency(
    issuer="https://identity.example.com/",
    audience="cerbere-api",
    jwks_url="https://identity.example.com/.well-known/jwks.json",
    tenant_claim="tenant_id",
)
app = create_app(store, actor_dependency=actor_dependency)
```

The verifier accepts RS256 and ES256 only, requires `exp`, `iat` and `sub`,
checks issuer and audience, and resolves the signing key from the HTTPS JWKS
endpoint. The tenant identifier comes from the verified `tenant_id` claim by
default. Configure the issuer, audience, JWKS URL and tenant claim for your
identity provider; never trust a user-controlled actor header.

Do not use a dependency that simply reads an untrusted `X-Actor-ID` header.
A production deployment must also configure TLS, trusted proxy behavior,
request limits, rate limiting and operational logging.

## Endpoints

All protected `/v1` routes require authentication and are scoped to the authenticated actor. The
actor is never read from the request body or query string. Public exceptions are the dynamic
badge SVG, its verification page, and the public-key endpoint; these expose summary evidence only.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health` | Public process health |
| POST | `/v1/audits` | Queue an audit of a public GitHub repository |
| POST | `/v1/audits/zip` | Queue an audit of an uploaded ZIP (raw body) |
| POST | `/v1/domain-audits` | Queue a conservative assessment of one verified public web origin |
| POST | `/v1/ownership` | Create a domain or GitHub ownership challenge |
| POST | `/v1/ownership/verify` | Verify the DNS/file challenge |
| POST | `/v1/badges` | Publish a dynamic badge for a verified target |
| GET | `/v1/badges/{id}.svg` | Dynamic badge image |
| GET | `/v1/badges/{id}` | Public verification page (`?format=json` for signed JSON) |
| GET | `/v1/badges/public-key.pem` | Public Ed25519 verification key |
| POST | `/v1/comprehensive-audits` | Queue one combined repository and domain assessment |
| GET | `/v1/audits` | List the actor's audits, newest first (keyset pagination) |
| GET | `/v1/audits/{id}` | Report when completed; `202` + state while queued/running; state + error when failed |
| GET | `/v1/audits/{id}/findings` | Normalized findings for one audit, ordered critical to info |
| GET | `/v1/findings` | Actor-wide findings with server-side filters, lifecycle counts and pagination |
| PATCH | `/v1/audits/{id}/findings/{finding_id}/lifecycle` | Set a finding to open, fixed or ignored (ignore requires a reason) |
| POST | `/v1/audits/{id}/remediation/pr` | Queue verified GitHub dependency remediation; returns `202` and a job ID |
| GET | `/v1/remediation/jobs/{job_id}` | Actor-scoped remediation job status and final Draft PR result |

### Creating a verified GitHub draft PR

The audited repository must be covered by the GrePurpl GitHub App installation. The API checks
installation presence, queues a durable remediation job, and immediately returns:

```http
POST /v1/audits/{audit_id}/remediation/pr
202 Accepted
{"job_id":"...","status":"queued"}
```

Poll `GET /v1/remediation/jobs/{job_id}` with the same authenticated account. The job moves
through `queued`, `running`, then `completed` or `failed`. A completed job contains the
draft PR URL, number, branch and verified dependency changes. A failed job returns a bounded
error message. The endpoint returns `404` if the job does not belong to the authenticated
actor. The API does not hold the HTTP request open while the repository is fetched, re-audited
and patched. A separate `grepurpl-remediation-worker` performs that work. The worker rechecks
the repository commit and GitHub App write permissions before it makes any changes.

Only independently verified dependency updates are written to a deterministic `cerbere/*`
branch. Existing branches and draft PRs are reused after an interrupted attempt. GrePurpl never
merges automatically. The queue allows at most three active remediation jobs per actor; excess
submissions return `429`. Apply migration 007 and deploy the remediation worker before enabling
this endpoint.

### Submitting a repository

```bash
curl -X POST https://api.example.com/v1/audits \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"repository_url": "https://github.com/OWNER/REPO", "engines": ["semgrep", "gitleaks"]}'
# 202 {"audit_id": "...", "status": "queued"}   (Location: /v1/audits/<id>)
```

Only canonical `https://github.com/OWNER/REPO` URLs are accepted (anything else is a 422, which
is the SSRF boundary). `engines` is optional (default: all of `semgrep`, `trivy`, `osv`, `gitleaks`, `hardening`, `checkov`, `zizmor`).


### Submitting a combined repository and domain assessment

```bash
curl -X POST https://api.example.com/v1/comprehensive-audits \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"repository_url":"https://github.com/OWNER/REPO","domain_url":"https://www.example.com","authorization_confirmed":true}'
```

This produces one report with source-code and external-surface engines, while keeping the
coverage and limitations of each scope explicit.

### Submitting a domain

```bash
curl -X POST https://api.example.com/v1/domain-audits \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"domain_url": "https://www.example.com", "authorization_confirmed": true}'
```

The API requires both a verified ownership claim and the explicit `authorization_confirmed` consent attestation. Start with `POST /v1/ownership` using `{"kind":"domain","target":"https://www.example.com"}`. Publish the returned TXT value at `_grepurpl-challenge.example.com`, or serve the value at `/.well-known/grepurpl-verify.txt` on that exact HTTPS host (redirects are not followed). Then call `POST /v1/ownership/verify`. The worker checks ownership again immediately before each domain scan. The worker checks the initial HTTP response and runs a bounded OWASP ZAP baseline spider (one-minute spider window) with passive rules only. It does not run active scans, port scans, authentication attempts, payload injection or exploit attempts. Domain scanning stays unavailable
until the operator sets `GREPURPL_DOMAIN_SCAN_EGRESS_GUARD=1` **after** enforcing outbound
network restrictions for the worker. DNS preflight alone cannot prevent DNS rebinding; use a
network-level egress policy that blocks private, loopback, link-local and metadata destinations. The passive spider can issue GET requests to discovered in-scope paths; do not scan production systems unless you are authorized and understand their behavior.

### Uploading a ZIP

```bash
curl -X POST "https://api.example.com/v1/audits/zip?name=my-app.zip" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/zip" \
  --data-binary @my-app.zip
```

The archive is the raw request body. It is capped at 50 MB (413), must start with ZIP magic
bytes (422) and is stored with mode `0600` outside any web root until the worker consumes and
deletes it. It is **never extracted or executed inside the request**. ZIP upload answers `501`
unless the server is configured with an upload directory.

### Lifecycle and errors

`queued -> running -> completed | failed`. A `failed` audit carries a short, sanitised `error`
(never server paths or stack traces). More than 5 queued/running audits per actor returns
`429` with `Retry-After`. An absent audit and an audit owned by another actor both return `404`.

## Ownership challenges and badges

GitHub ownership uses a `.grepurpl-verify` file at the root of the repository default branch. Domain file verification proves control of that exact hostname only; it does not prove control of sibling subdomains. The public badge is an audit snapshot, not a certification. It becomes stale after 30 days or when a newer GitHub commit is detected. Combined repository+domain reports are not badge sources yet.

Badge and ownership-verification endpoints still need gateway-level rate limits before public exposure. The dashboard currently has no ownership-verification UI; use the API directly until that screen is implemented.

## Deliberate limits

Not yet implemented: user/session management, webhooks, scheduled re-scans and per-IP rate
limiting (put the API behind a gateway that provides it).
The worker must run on a separate host from the API. See [Deployment](DEPLOYMENT.md).

## Local development

Install the package dependencies, then wire a real development authentication
dependency in the hosting application. The default app intentionally returns
401 for protected routes.


### Security Events findings and lifecycle

`GET /v1/findings?limit=25&offset=0&severity=high&status=open&q=sql&include_test_demo=false`
returns one actor-scoped page, the filtered result total, and unfiltered lifecycle counters
(open/fixed/ignored) for the same actor and test/demo visibility setting. Supported lifecycle
statuses are `open`, `fixed` and `ignored`; scanner evidence status remains a separate field.

`PATCH /v1/audits/{audit_id}/findings/{finding_id}/lifecycle` accepts
`{"status":"fixed"}`, `{"status":"open"}`, or
`{"status":"ignored","reason":"Accepted risk for this release"}`. An ignored finding must
include a non-empty reason. Marking a finding fixed records a user workflow assertion only;
it does not claim that a re-audit verified the change. All reads and writes are scoped to the
verified actor. The findings page also includes `guidance.why_it_matters` and
`guidance.how_to_fix` only when the finding's exact rule ID has reviewed guidance in the
built-in rule catalog, or when dependency metadata includes a package and scanner-reported fixed
versions. Unknown and third-party rules without sufficient package evidence omit those fields
rather than receiving generic or guessed advice. Apply migration `009_finding_lifecycle.sql` before enabling these endpoints.
