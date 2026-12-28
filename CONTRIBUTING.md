# Contributing

## Setup

```bash
python -m venv .venv && source .venv/bin/activate
python -m pip install -e ".[dev,mcp]"
```

## Checks (the same as CI)

```bash
semgrep --validate --config rules/semgrep.yml   # needs network for the lint rules
pytest --cov=cerbere_flow
ruff check .
mypy src
```

## Adding or changing a Semgrep rule

1. Add the rule to `rules/semgrep.yml` with `metadata.cwe`.
2. Add at least one **positive** fixture (`tests/fixtures/vulnerable_*.py`) and one **negative**
   look-alike (`tests/fixtures/safe_*.py`).
3. Register them in `tests/test_rules.py`. A rule without fixtures is not accepted.
4. Note any known false negatives in `benchmarks/README.md`.

Changing the rules changes `rules_digest`, so old reports are no longer comparable with new ones —
that is intended.

## Principles

- Never execute analysed code.
- A failed or skipped check is never reported as "clean".
- Do not present scores or percentages as proof of security.
- Keep source paths relative and reports reproducible (no temp paths, no timestamps in ids).

Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).
