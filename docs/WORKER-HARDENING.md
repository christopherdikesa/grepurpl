# Production worker hardening

The worker analyses untrusted source files. It must not execute repository code.
The production overlay adds a custom seccomp deny-list for high-risk kernel
interfaces, init handling and restart policy. It does not replace a rootless
daemon, host firewall, mandatory access control or a disposable VM boundary.

## Start

1. Provision a dedicated Linux host or VM for the worker. Do not share it with
   customer workloads or the public API.
2. Install Docker Engine in rootless mode for a dedicated unprivileged service
   account. Do not expose a rootful Docker socket to the worker.
3. Configure the host firewall to deny cloud metadata, private networks and
   arbitrary outbound destinations. Permit only the database endpoint and
   explicitly required source/registry endpoints. Prefer an egress proxy.
4. Apply the production secrets policy: worker gets only its queue/database
   role credential and a narrowly scoped read-only source-fetch token. Never
   pass API signing keys, OIDC secrets, cloud credentials or tenant secrets.
5. Run `sh scripts/run-rootless-worker.sh` as the dedicated worker account.
6. Confirm the effective seccomp profile and test network, filesystem, process,
   memory and disk limits on the actual host before accepting customer jobs.

The included seccomp profile denies selected kernel interfaces associated with
namespace changes, kernel module loading, tracing, BPF and privileged host
operations. Its default is allow, so it is defense in depth, not a complete
syscall allowlist. Review it against the deployed scanner binaries and kernel
before changing it. Rootless Docker may not support every resource-control
feature on every distribution; verify effective limits rather than trusting
Compose declarations.

## Isolation boundary

This overlay does not create one VM/container per audit. The worker remains a
long-lived service and the source directory is processed as data by static
analyzers. Do not enable execution of customer build scripts, package hooks,
tests or arbitrary commands. For hostile executable workloads, use a dedicated
microVM/gVisor runtime with per-job storage, network policy, timeout and
process-tree teardown, then complete adversarial escape tests.
