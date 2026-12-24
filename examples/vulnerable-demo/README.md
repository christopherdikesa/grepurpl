# vulnerable-demo

A tiny app that is **vulnerable on purpose**, to check that grepurpl really detects things.
Push it to a new public GitHub repo, then scan that repo. Never deploy it.

## What grepurpl should find

| Where | Problem | Found by | Needs |
| --- | --- | --- | --- |
| `app.py` `/user` | SQL built with string formatting | Semgrep rule `sql-string-formatting` | Semgrep (Linux/WSL/Docker) |
| `app.py` `/ping` | `shell=True` with user input | Semgrep rule on subprocess | Semgrep |
| `app.py` `/calc` | `eval()` on user input | Semgrep `eval-exec` | Semgrep |
| `app.py` `/session` | `pickle.loads` on request data | Semgrep `pickle-loads` | Semgrep |
| `app.py` `/settings` | `yaml.load` without a safe loader | Semgrep `yaml-unsafe-load` | Semgrep |
| `app.py` `/fetch` | `verify=False` | Semgrep `requests-verify-false` | Semgrep |
| `config.py` | Hard-coded secret key | Gitleaks | Gitleaks |
| `requirements.txt` | Old flask, requests, pyyaml with known CVEs | Trivy | Trivy + its database |

If a row is missing from the report, check the engine statuses printed with the result: an engine
that is `unavailable` cannot find anything, and that is not the same as "no vulnerability".
