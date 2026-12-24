# Roadmap: from CLI to hosted service

Product goal: connect a GitHub repository or upload a ZIP; Cerbere finds vulnerabilities, attacks
the code to confirm them, proposes fixes, and proves — with a percentage — that the fixed code is
better. A subscription adds continuous protection.

Status legend: ✅ done · 🔨 next · 🛣️ later. Order is by dependency, not by date.

## Phase 1 — Trustworthy static core (✅ mostly done)

- ✅ Public GitHub ingestion pinned to a commit SHA
- ✅ ZIP upload and local-folder ingestion with hardening
- ✅ Semgrep (local rules) + Trivy adapters, normalised evidence, stable fingerprints
- ✅ Before/after verification with an effectiveness percentage
- ✅ Gitleaks secret scanning (values always redacted)
- 🔨 Secret scanning of git history (requires fetching history; GitHub App flow)
- 🔨 Grow the rule pack and the labelled benchmark (positive / negative / fixed / boundary fixtures per rule)
- 🔨 JavaScript/TypeScript, Go and Java rules (today only Python is covered; other languages make coverage "incomplete")

## Phase 2 — "Break it": dynamic validation (🛣️)

Goal: move findings from `detected` to `confirmed` with evidence.

- Per-class confirmation strategies (e.g. SQL injection payloads against the extracted function or a
  generated harness; dependency-reachability checks for CVEs).
- Runs **only** in disposable sandboxes: no network, non-root, dropped capabilities, CPU/memory/time
  limits, read-only source mount.
- **Explicit authorization required**; never against third-party production systems.
- Output: a reproducible exploit regression test per confirmed finding.

Why it matters commercially: once findings are *confirmed*, the observed-risk score becomes
computable (it is withheld today while signals are unresolved), and the fix proof becomes
"exploit passes before, fails after".

## Phase 3 — Fix suggestions (🛣️)

- AI-proposed patches with explanation; AI may propose, **never** upgrades severity or confidence.
- Every suggested patch is re-audited with `cerbere-compare`; only patches with no regressions are
  offered.
- Pull-request creation through a GitHub App.
- Repository content is treated as untrusted data in every prompt (prompt-injection boundary).

## Phase 4 — Hosted product (🔨)

- ✅ PostgreSQL persistence for completed reports and normalized findings, with actor-scoped reads
- ✅ Read-only FastAPI endpoints for reports and findings; protected routes default-deny
- ✅ OIDC JWT verification (RS256/ES256, issuer/audience/expiry, HTTPS JWKS) and verified tenant scoping
- 🔨 Identity-provider configuration, tenant provisioning and production session lifecycle
- 🔨 Background queue, audit submission API and disposable worker deployment
- 🛣️ Web dashboard, private-repository access, GitHub App and billing

- Web app: "Connect GitHub" (GitHub App, least-privilege) or "Upload ZIP"; report page with
  coverage, findings, evidence and before/after proof.
- Private-repository access, queue + disposable workers, signed provenance-rich reports.
- Public scoring **only after** the release gates in [Scoring](SCORING.md) are met (labelled
  benchmark, per-rule precision/recall, comparison with established tools).
- No customer source used for model training by default.

## Phase 5 — Subscription (🛣️)

Candidate plan structure (to validate with users):

| Tier | Includes |
| --- | --- |
| Free | Public repos, limited audits per month |
| Pro | Private repos, fix suggestions, before/after proofs, history |
| Team | Continuous monitoring on every push/PR, rule-pack updates, alerts, PR comments, CI gate |

"Preventing attacks" is delivered as **prevention before merge** (CI gates, blocking regressions,
dependency-update alerts, rule updates) — Cerbere does not claim to stop attacks in production.

## Claims we will not make

- "Your code is X % secure" / "100 % secure".
- A public grade before calibration.
- That a fix is effective without naming the checks that support it.


## Status update (v0.4)

- ✅ Audit submission API (GitHub URL, ZIP upload), PostgreSQL job queue, worker, quotas
- ✅ Dependency fix agent with re-audit verification; draft PR publisher
- ✅ Real-PostgreSQL integration tests in CI
- 🔨 Frontend wired to the API (list audits, status, report)
- 🔨 GitHub App installation flow (replaces personal tokens for PRs)
- 🔨 Rule-specific exploit reproduction before any finding is called `confirmed`
- 🔨 Scheduled re-scans of monitored repositories and diff against the previous audit
