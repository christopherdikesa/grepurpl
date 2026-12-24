# Production readiness gates

This document is the operational acceptance checklist for the six engineering phases. A checked item must be supported by code, a reproducible test or an observable deployment control. A document describing a control does not mean that control is deployed.

## Current release posture

**The repository is not yet ready to process arbitrary executable customer workloads in production.** The supported customer workflow is static analysis of untrusted source data. The API, worker and database are separate application roles, but the static worker is still a long-lived service and is not provisioned as a disposable per-job VM.

| Phase | Current posture | Blocking evidence |
| --- | --- | --- |
| 1. Worker isolation | Partial | Rootless startup guard, Compose overlay and seccomp deny-list added; still needs deployed rootless host, host egress policy, disposable per-job VM/runtime and adversarial tests |
| 2. Detection quality | Partial | CI benchmark now reports selected Python/JavaScript rules; needs broader labelled corpus, independent review and held-out evaluation |
| 3. Dynamic validation | Experimental | Rootless preflight enforced; still needs persisted authorization, customer-specific adapters, signed harness image and deployed sandbox |
| 4. Remediation | Narrowly implemented | More fix classes and regression execution in isolated workers |
| 5. Provenance | Partial | Canonical provenance + Ed25519 sign/verify and Python-environment SPDX SBOM implemented; full source/container SBOM, managed key custody/rotation and independent trust distribution remain |
| 6. Operations/integrations | Partial | Reusable Semgrep PR workflow and release SBOM workflow added; still needs GitHub App, Code Scanning upload, production tenant lifecycle, SSO/RBAC, observability, backup/restore and billing |

## Phase 1 — Worker isolation

### Required deployment topology

- Internet-facing API has no Docker socket, scanner binaries or customer source mount.
- PostgreSQL is private and accepts connections only from the API/worker security groups.
- Static worker runs on a dedicated host/VM or an independently isolated worker pool.
- Worker receives only the database credential needed for its queue role and a read-only source-fetch credential if required.
- No OIDC signing material, API secrets, cloud credentials, SSH agent, developer home directory or host Docker socket is exposed to the worker.
- Each job gets a unique temporary workspace, strict disk quota, wall-clock deadline and cleanup on success, failure, timeout and worker restart.
- Host firewall denies access to cloud metadata, private service ranges and arbitrary outbound destinations. Required source access uses a narrow egress proxy/allowlist.
- Dynamic validation uses a separate rootless Docker daemon or microVM/gVisor runtime, not the static worker's long-lived container.

### Verification evidence

- Confirm rootless daemon identity and runtime configuration from the deployed host.
- Inspect the effective seccomp and AppArmor/SELinux policy.
- Run test jobs attempting loopback/private-network/metadata access, filesystem escape, process exhaustion, disk exhaustion and cross-job reads.
- Verify timeouts kill the complete job process tree and cleanup survives worker termination.
- Capture host/runtime versions and test results in a release artifact.

A Compose service with read-only filesystem, dropped capabilities and memory/CPU/PID limits is useful defense in depth. It is not equivalent to the deployment topology above.

## Phase 2 — Detection quality

Maintain a versioned benchmark manifest. Each case must include a unique ID, language, rule ID, fixture path, expected outcome (positive/negative), expected location where applicable, provenance and reviewer.

For each rule and supported language, report:

- TP, FP, FN and TN counts;
- precision = TP / (TP + FP);
- recall = TP / (TP + FN);
- false-positive and false-negative rates;
- unsupported/parse-error/indeterminate rate;
- runtime and resource consumption.

Do not calculate a metric when its denominator is zero; report it as unavailable. Keep tuning fixtures separate from held-out release fixtures. A benchmark run must record the source commit, rules digest, scanner versions and benchmark-manifest digest.

## Phase 3 — Dynamic validation

Before a customer finding can be labelled confirmed:

1. An authenticated approver grants permission for the canonical repository, immutable commit and exact scenario.
2. The grant is persisted, expires, and is revalidated immediately before execution.
3. A reviewed adapter maps one rule to a safe, finite test harness. It never invokes repository build scripts, package hooks or arbitrary commands.
4. The harness image is built from pinned inputs, scanned, signed and deployed by digest allowlist.
5. Execution occurs on the Phase 1 isolated runtime with no secrets and no network by default.
6. Output is bounded, sanitized, identity-bound and stored with a deterministic evidence hash.
7. Timeout, unsupported context, missing evidence, failed setup or inconclusive reproduction returns indeterminate — never clean.

The current SQL control harness only verifies that grepurpl's own vulnerable/fixed examples behave as expected.

## Phase 4 — Remediation

Every automated change must include:

- exact base and candidate commit identifiers;
- patch diff and a list of modified files;
- reason and supported vulnerability class;
- dependency/version provenance where relevant;
- test results and exit codes;
- same-rules/same-engines re-audit;
- zero introduced findings and complete comparison coverage;
- explicit human review before merge.

Do not silently modify source. Do not merge a patch because a model says it is safe. Unsupported remediation classes must be reported as unsupported rather than guessed.

## Phase 5 — Provenance and attestations

A trusted report should bind:

- repository identity, immutable commit and source snapshot digest;
- audit start/end timestamps;
- grepurpl version and schema version;
- scanner names/versions and execution statuses;
- rule pack digest and coverage;
- Trivy database version, update and next-update timestamps;
- runtime/harness image digest and scenario version, when applicable;
- normalized findings, evidence hashes and remediation comparison;
- signer identity, signature algorithm, key identifier and verification result.

Generate SBOMs in CycloneDX or SPDX for the application dependency inventory and grepurpl release artifacts. Sign canonical report bytes and release provenance using managed keys. Publish public verification instructions, key rotation/revocation policy and a verifier. An evidence hash is not a digital signature.

## Phase 6 — Operations and integrations

Before general availability, validate:

- GitHub App installation, least-privilege permissions, webhook signature verification and idempotent delivery;
- pull-request checks with stable status contexts and policy configuration;
- tenant provisioning, SSO/RBAC, session revocation and audited administrative actions;
- quotas, abuse/rate limits, retention/deletion controls and support access;
- structured logs, metrics, traces, alerting and incident response;
- encrypted backups, tested restore and disaster recovery objectives;
- dependency/image update process, vulnerability disclosure and release rollback;
- load, concurrency, queue recovery and tenant isolation tests;
- billing and subscription lifecycle only after usage metering is reliable.

## Release decision

Do not announce a phase as complete based on merged code alone. Record the commit, test run, environment, operator and evidence artifact for every release gate. Reassess this checklist whenever the worker architecture, scanner set, authorization model or report schema changes.
