# Source ingestion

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

## ZIP uploads (`--zip`)

The archive is untrusted. Before anything is written:

- the upload size, entry count, per-file size and total *decompressed* size are limited;
- limits are enforced on bytes actually read, not on sizes declared in the zip header;
- paths that are absolute, contain `..`, backslashes or NUL, or escape the workspace reject the
  whole archive;
- symlinks, special files and encrypted entries are skipped and listed in the report;
- very high compression ratios on large files are skipped.

The archive's SHA-256 is recorded in place of a commit SHA (`sha256:<digest>`), so the same upload
always yields the same revision id.

## Local folders (`--path`)

The folder is copied into an isolated workspace (symlinks are never followed, `.git`,
`node_modules`, virtualenvs are ignored) and identified by a deterministic digest of its paths and
contents.

## GitHub rate limits

Unauthenticated GitHub API calls are limited (60/hour) and one request is made per file, so larger
repositories need `GITHUB_TOKEN` (any token, read-only public data). The token is sent to
`api.github.com` only; redirects are never followed. Rate-limit, 404 and rename errors are reported
as clear messages.
