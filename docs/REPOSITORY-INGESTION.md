# Public repository ingestion

## Supported input

The first release accepts only canonical public GitHub repository URLs:
`https://github.com/OWNER/REPOSITORY`.

It rejects arbitrary hosts, HTTP, credentials, ports, query strings, fragments,
nested paths and non-repository URLs. This is an intentional SSRF boundary.

## Retrieval behavior

Cerbere uses GitHub's HTTPS REST API to resolve the default branch to an
immutable commit SHA, then fetches its recursive Git tree and blobs. It does
not run `git clone`, package managers, build scripts, hooks, tests or code from
the repository.

Limits are enforced for tree entries, individual blob size and aggregate
source bytes. Truncated trees are rejected rather than silently treated as
complete. Oversized files are skipped and listed in the report. Paths are
validated before writing and must remain under the temporary workspace.

## Remaining production hardening

- Add authenticated GitHub App access for private repositories in a separate flow.
- Add request-level rate-limit handling and bounded retries with jitter.
- Add a streaming response-size cap before buffering blob payloads.
- Add a per-audit wall-clock and disk quota enforced by the worker runtime.
- Run analyzers in a disposable container with read-only source mounts,
  no network, non-root UID, dropped capabilities and CPU/memory/process limits.
- Persist an immutable audit manifest and retain source only for the minimum
  required period.
