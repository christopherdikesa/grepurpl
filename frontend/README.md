# grepurpl web

Next.js App Router frontend for grepurpl.

## Local development (PowerShell)

```powershell
cd frontend
npm ci
npm run dev
```

Open http://localhost:3000.

## Routes

- / — public product page and anonymous public repository scan form.
- /dashboard — authenticated audit workspace.
- /login — authentication and public-scan claim flow.

## Product capability boundary

The current assessment is static-only. It combines the checked-in Semgrep rule pack, Trivy filesystem dependency scanning and Gitleaks secret scanning. The API queues work for a separate worker; it does not run scanners in request handlers.

The report exposes finding evidence, engine status, inventory and per-language Semgrep rule counts. A clean result does not establish that a repository is secure. Dynamic exploit validation is not implemented.

Remediation is deliberately narrow: pinned Python dependency upgrades in supported requirements files, followed by a second audit. Draft PR creation is available only for supported verified updates; this is not general-purpose code auto-remediation.

Before-and-after verification requires the same rule pack and engine versions, successful engines, no remaining baseline findings and no newly introduced findings for a fully verified status. Partial remediation and regressions are reported separately.
