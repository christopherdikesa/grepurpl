# Read API

Cerbere exposes a small read-only HTTP API for completed audit reports. It does
not run scanners inside HTTP requests and does not accept repository source code
through these endpoints.

## Authentication boundary

The hosting application must provide an authentication dependency to
`create_app(store, actor_dependency=...)`. That dependency must validate the
session or token and return a stable tenant/user identifier. The API defaults
to rejecting all protected requests. It never accepts `actor_id` from a URL,
query parameter or request body.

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
