# Fix agent (dependencies)

`cerbere-fix` proposes a fix, applies it to an **isolated copy**, re-audits the copy with the same
rules and engines, and only then calls the result `ready_for_pr`. Your files are never modified.

```bash
cerbere-fix --path ./my-app --patch-out fix.patch        # local folder
cerbere-fix --zip my-app.zip                              # uploaded archive
cerbere-fix https://github.com/OWNER/REPO --open-pr       # draft PR (CERBERE_GITHUB_TOKEN)
```

Exit codes: `0` ready (or PR opened), `2` not ready, `1` error.

## What it fixes today

Python dependencies pinned with `==` in `requirements*.txt`, using the fixed versions published
by the vulnerability database (Trivy). It picks the **smallest fix on the installed major
version**, falls back to a major upgrade (flagged in the PR), and uses the highest version needed
when several vulnerabilities affect one package. It is deterministic: no AI and no network.

## DeepSeek code-proposal foundation

The opt-in AI review engine now defaults to DeepSeek when `GREPURPL_AI_PROVIDER` is not set.
Configure `DEEPSEEK_API_KEY` on the server; optionally set `GREPURPL_AI_MODEL`
(default: `deepseek-chat`). This provider is also used by the guarded code-patch proposal
module in `cerbere_flow.deepseek_remediation`.

That module accepts one finding and one repository-relative source file, redacts common
secret formats before sending source to DeepSeek, and accepts only a bounded unified diff
targeting that same file. It records the source SHA-256 so a caller can reject stale proposals.
It does **not** apply patches, execute repository code, run tests, mark findings fixed, or
open PRs. It is a proposal primitive, not yet connected to the queued GitHub remediation
workflow or dashboard. Never treat a model response as a verified fix.

## What it refuses (and says why)

Lockfiles (`package-lock.json`, `poetry.lock`, ...), version ranges, requirements with `--hash`,
pins that changed since the audit, vulnerabilities with no published fix, and unreadable or
out-of-tree manifests. Hard-coded secrets are never "fixed" by editing code: the credential must
be rotated.

## When a change is `ready_for_pr`

All of the following must hold:

1. the re-audit is comparable (same rule pack, same engines, every engine finished);
2. every applied upgrade has its findings **absent** from the re-audit;
3. the change introduced **no** new finding.

## Pull request guarantees

Draft only; written to a new `cerbere/fix-dependencies-<digest>` branch, never the base branch;
aborted if a file changed on the base branch since the audit; never merged by Cerbere. The PR body
states plainly that **your tests were not run** and that the verification covers only the executed
scanners.

## Not yet covered

Code fixes (e.g. parameterising SQL), npm/Poetry lockfile regeneration, and exploit re-testing
(see the [Roadmap](ROADMAP.md)).
