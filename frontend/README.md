# Cerbere web

Next.js App Router frontend for Cerbere.

## Local development (PowerShell)

```powershell
cd frontend
npm install
npm run dev
```

Open http://localhost:3000.

## Routes

- `/` — public product landing page and repository URL input.
- `/dashboard` — dashboard UI preview with deliberately empty metrics.

## Integration boundary

The landing form validates GitHub URL shape but does not start an audit yet. The dashboard is a visual shell and contains no fabricated security metrics. The API currently exposes authenticated read endpoints for persisted audits; audit submission, queue processing, browser session handling, and GitHub App installation still need to be integrated before these screens become live product workflows.

The dashboard is built from the uploaded Cerbere dashboard mockup as a visual reference. Connect real API data only after authentication and audit lifecycle contracts are finalized.
