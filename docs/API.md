# Read API

Cerbere exposes a small read-only HTTP API for completed audit reports. It does
not run scanners inside HTTP requests and does not accept repository source code
through these endpoints.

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

- `GET /health`: public process health.
- `GET /v1/audits/{audit_id}`: report, scoped to the authenticated actor.
- `GET /v1/audits/{audit_id}/findings`: normalized findings, scoped to the
  authenticated actor.

An absent audit and an audit owned by another actor both return 404 to avoid
disclosing cross-tenant resource existence. Invalid UUIDs return 422.

## Deliberate limits

This is a read API, not yet the hosted audit workflow. Audit submission,
background queueing, upload handling, GitHub App installation, user/session
authentication, pagination and rate limiting remain separate work. Do not
expose this API publicly until a real authentication dependency and the
production worker isolation controls are deployed.

## Local development

Install the package dependencies, then wire a real development authentication
dependency in the hosting application. The default app intentionally returns
401 for protected routes.
