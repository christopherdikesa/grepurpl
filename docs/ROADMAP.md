# Roadmap: from evidence-driven scanner to production security platform

grepurpl's product goal is an auditable security workflow: inspect a source snapshot, identify actionable risks, validate only what can be safely validated, propose reviewable changes, and preserve evidence that supports each conclusion.

Status legend: ✅ implemented in the repository · 🟡 partial / experimental · 🔴 not implemented or externally gated.

## Phase 1 — Isolated execution and worker trust boundary

**Goal:** untrusted repositories cannot reach credentials, other tenants, internal services or the worker host, and cannot exhaust shared infrastructure.

- 🟡 Separate API, worker and database roles; the Compose worker is non-root, read-only, capability-restricted and resource-limited.
- 🟡 Static analyzers do not intentionally execute repository code, but currently run inside the long-lived worker container rather than a disposable per-job sandbox.
- 🟡 Dynamic harness argv applies no network, read-only source, non-root UID, dropped capabilities, no-new-privileges and basic resource limits; runner refuses rootful Docker.\n- 🟡 A production Compose overlay, selected-syscall seccomp deny-list and rootless startup guard are available; host policy and disposable per-job isolation are not verified.
- 🔴 Provision and verify a dedicated rootless runtime or microVM/gVisor host.
- 🔴 Enforce host-level egress denial/allowlists, seccomp and AppArmor/SELinux policy, disk quotas and per-job process-tree cleanup.
- 🔴 Add adversarial isolation tests against the actual deployed runtime, including cross-tenant and host/metadata access attempts.

**Release gate:** do not run customer-controlled executable workloads until the host/runtime controls are deployed and independently tested. Current static analysis remains the only supported customer-source execution mode.

## Phase 2 — Detection quality and measurable coverage

**Goal:** measure rule quality rather than infer it from scanner output volume.

- ✅ Local Semgrep rules and explicit engine/language/rule coverage metadata.
- 🟡 Positive and negative Python fixtures exist for selected rules.
- 🔴 Expand labelled vulnerable, safe, fixed and boundary fixtures across Python, JavaScript/TypeScript, dependency manifests, secrets, IaC and deployment configuration.
- 🔴 Add a reproducible benchmark runner and publish per-rule precision, recall, false-positive rate, false-negative rate, runtime and indeterminate rate.
- 🔴 Keep a held-out evaluation set and require review for rule changes that materially alter quality.

**Release gate:** no production-grade or broad language-coverage claim without a labelled benchmark and documented limitations.

## Phase 3 — Dynamic validation

**Goal:** distinguish a static signal from a reproducible vulnerability in the exact customer revision.

- 🟡 Authorization model is revision- and scenario-scoped; the SQL harness exercises Cerbere-owned vulnerable/fixed SQLite controls.
- 🟡 Runner validates image digest, bounds output, enforces a timeout, requires a rootless Docker daemon and performs best-effort cleanup.
- 🔴 Persist approvals and evidence through the product/API.
- 🔴 Build and sign the harness image; pin its digest in deployment policy.
- 🔴 Implement rule-specific adapters that safely validate customer code without running arbitrary repository scripts.
- 🔴 Run the harness on the isolated runtime from Phase 1 and test cleanup under timeout, crash and worker restart.
- 🔴 Bind validated evidence to finding identity and exact before/after source revisions.

**Release gate:** the current harness is a control test only. It must never label a customer finding as confirmed.

## Phase 4 — Remediation and regression proof

**Goal:** every offered patch is reviewable, tested and re-audited; unsafe or unverified changes are withheld.

- ✅ Pinned Python dependency updates with patch output and same-configuration re-audit.
- 🟡 Supported dependency fixes can produce draft pull requests after verification.
- 🔴 Add rule-specific code and configuration fixes with narrow diffs and explicit confidence.
- 🔴 Add test selection and regression execution in the isolated environment.
- 🔴 Extend verification to Docker, CI, IaC and cloud configuration without claiming universal auto-fix.
- 🔴 Require zero introduced findings and complete comparable evidence before a patch is marked verified.

**Release gate:** AI or heuristics may propose a patch; only deterministic checks and reviewable evidence may approve its status.

## Phase 5 — Provenance, attestations and supply chain

**Goal:** a report can be independently tied to the exact source, rules, tools, databases and remediation evidence that produced it.

- ✅ Reports retain source revision/digest, scanner versions, rule-pack digest, finding evidence hashes and Trivy database metadata.
- 🟡 Stable fingerprints support before/after comparison.
- 🔴 Define a versioned provenance schema covering source snapshot, engines, rule pack, database versions, runtime/harness image digest, timestamps, findings and remediation evidence.
- 🔴 Generate CycloneDX or SPDX SBOMs for scanned dependencies and the grepurpl release artifacts.
- 🔴 Sign reports and release attestations with managed keys; publish verification instructions and key-rotation policy.
- 🔴 Add tamper-evident storage/retention and verify signatures before displaying trusted status.

**Release gate:** hashes alone are not signatures. Do not claim signed reports or complete software supply-chain attestation until keys, signatures and verification are implemented.

## Phase 6 — Production operations and integrations

**Goal:** turn the existing API and web surface into a dependable multi-tenant service.

- ✅ FastAPI submission/read endpoints, PostgreSQL queue, worker, scheduled scans and tenant-scoped persistence are present.
- 🟡 OIDC token validation and tenant scoping exist; production identity-provider provisioning and operational lifecycle need deployment validation.
- 🔴 GitHub App installation and least-privilege repository permissions.
- 🔴 CI/PR integration with status checks, policy gates and verified regression reporting.
- 🔴 Production tenant onboarding, SSO/RBAC, audit logs, quotas, abuse controls, observability, backup/restore and incident runbooks.
- 🔴 Billing, subscription lifecycle and customer support operations.
- 🔴 Reliability and security validation under realistic concurrent load.

**Release gate:** deploy with managed secrets, TLS, database backups, alerting, tested disaster recovery and a documented incident process.

## Claims we will not make

- "Your code is X% secure" or "100% secure".
- That a static match is an exploitable vulnerability without rule-specific confirmation.
- That the dynamic harness validates customer applications before the adapter exists.
- That Docker flags alone create a complete hostile-code sandbox.
- That reports are signed or supply-chain attestations are complete before cryptographic verification exists.
- That remediation is a universal autonomous code repair system.

See [Worker hardening](WORKER-HARDENING.md), [GitHub Actions integration](GITHUB-ACTION.md), [Production readiness](PRODUCTION-READINESS.md), [Sandbox threat model](SANDBOX-THREAT-MODEL.md), [Validation policy](VALIDATION.md) and [Dynamic validation runbook](DYNAMIC-VALIDATION-RUNBOOK.md).
