# Dynamic sandbox threat model

## Scope

The static audit pipeline does not execute repository code. Dynamic validation is
a separate, opt-in capability. This document defines the minimum worker-side
controls before any repository-derived program is run.

The current `cerbere_flow.sandbox` module only builds a Docker argument vector
for a Cerbere-owned harness. It does **not** launch containers, provide a
sandbox by itself, or make arbitrary repository commands safe.

## Trust boundaries and attacker model

Treat repository files, manifests, package metadata, test data, and generated
artifacts as attacker-controlled. An attacker may try to:

- read worker files, credentials, or other tenants' source;
- access the host or Docker daemon;
- reach internal services or the public internet;
- fork-bomb, exhaust memory, CPU, disk, file descriptors, or process slots;
- exploit the harness, language runtime, scanner, or container runtime;
- influence an LLM through prompt injection embedded in repository content.

The Docker daemon, worker host, harness image build pipeline, and policy
configuration are trusted infrastructure and must be secured independently.

## Required controls before enabling dynamic validation

1. **Explicit authorization:** require an auditable authorization record for
   the exact repository revision and validation class. Never test a third-party
   production target.
2. **Trusted harness only:** use a Cerbere-maintained entrypoint and a finite
   allowlist of scenarios. Never accept a shell command, Docker arguments,
   Dockerfile, entrypoint, or test command from repository content.
3. **Immutable image:** pin the harness image by digest and pull/verify it in
   the trusted worker deployment process. Runtime uses `--pull=never`.
4. **Rootless runtime:** use a dedicated rootless Docker daemon or a stronger
   isolation runtime. Do not mount the Docker socket into the container.
5. **No network by default:** use an isolated network namespace with no external
   egress. A scenario requiring a database must use a disposable local service
   on a separately controlled private network, not production infrastructure.
6. **Least privilege:** non-root UID, no Linux capabilities, no-new-privileges,
   seccomp plus AppArmor/SELinux where available.
7. **Resource bounds:** enforce CPU, memory, swap, PID, file descriptor, disk,
   and wall-clock limits at the worker/runtime layer. Kill the complete
   container process tree on timeout.
8. **Filesystem isolation:** mount source read-only; provide only a small,
   disposable writable tmpfs; never mount host paths beyond the source snapshot.
9. **No secrets:** pass no production credentials, cloud metadata access, SSH
   agent, package registry token, or customer environment variables.
10. **Cleanup and evidence:** destroy the container and temporary resources;
    retain only sanitized, bounded evidence, tool/image digests, scenario
    version, source revision, and execution outcome.

Docker flags alone are not a complete security boundary. Host kernel, rootless
daemon configuration, runtime versions, worker isolation, logging, and cleanup
must be reviewed and tested. gVisor or a microVM runtime should be evaluated
before running higher-risk workloads.

## Result semantics

- A successful reproduction with strong evidence may mark a finding
  `confirmed`.
- A failed reproduction does not prove the code is safe; report
  `not_confirmed` or `indeterminate` according to the reason.
- Timeout, harness error, missing dependency, or infrastructure failure must
  never be converted into a clean result.
- Dynamic evidence must identify the exact source revision, harness digest,
  scenario version, and relevant sanitized observations.

## Initial supported scenario

The first intended scenario is SQL-injection validation against a generated,
local-only harness. It must not boot the repository's application, run its
package lifecycle hooks, or execute its test suite. A disposable database and
controlled fixtures are created by Cerbere infrastructure. This scenario is
not enabled until authorization, worker isolation, timeout enforcement,
evidence handling, and integration tests are implemented.

## Current implementation status

- Implemented: deterministic Docker argv builder with digest-pinned image,
  read-only source mount, network disabled, non-root UID, dropped capabilities,
  no-new-privileges, and basic CPU/memory/PID/file-descriptor bounds.
- Implemented for static analyzers: POSIX subprocesses run in a new process
  group and the complete group is killed on timeout or output overflow.
- Defense in depth in local Compose: read-only worker root, non-root identity,
  dropped capabilities, no-new-privileges, resource limits and bounded noexec
  temporary filesystems.
- Not implemented: Docker execution of dynamic harnesses, rootless daemon
  provisioning, custom seccomp/AppArmor policy management, container-level
  wall-clock/process-tree enforcement, disposable database orchestration,
  authorization persistence, or dynamic finding confirmation.


### Rootless daemon preflight

The opt-in runner now checks Docker SecurityOptions before starting a container
and returns an indeterminate result if rootless mode is not reported. This
prevents accidental launch through a rootful daemon. It does not provision or
attest the daemon, apply host firewall policy, or prove isolation against a
container escape. Those remain deployment gates.
