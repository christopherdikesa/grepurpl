# Run everything with Docker (all engines)

Semgrep does not run natively on Windows, so on a Windows PC a local worker cannot find code
vulnerabilities, and without Trivy's database it cannot find dependency CVEs either. The Docker image
has all three engines (Semgrep, Gitleaks, Trivy with its database).

```powershell
# in the project folder; stop the old single database container first if it uses the same ports
Set-Content .env "GITHUB_TOKEN=github_pat_your_real_token"
docker compose up --build        # first build takes a few minutes (downloads tools + Trivy database)
```

Services: `db` (PostgreSQL, port 5434, migrations applied on first start), `api` (port 8000),
`worker`, `scheduler`. Run the website separately: `cd frontend; npm run dev`.

## Check detection without GitHub

```powershell
$r = (docker compose run --rm -T worker cerbere-audit --path examples/vulnerable-demo | Out-String) | ConvertFrom-Json
$r.engines | Select-Object engine, status
$r.engines.findings | Select-Object severity, title
```

Expected: every engine `success`, about 7 code/secret findings, plus the known CVEs of the old
`flask`, `requests` and `pyyaml` pins. See `examples/vulnerable-demo/README.md` for the table.
An engine with status `unavailable` or `error` means "could not check", never "clean".

## Known limits

- The Trivy database is baked into the image and goes stale; rebuild (`docker compose build --no-cache`)
  regularly. A production deployment should refresh it on a schedule.
- This setup has not been exercised end-to-end by the author's CI (no Docker in the build sandbox); the
  binary downloads and their checksums were verified separately.
