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
