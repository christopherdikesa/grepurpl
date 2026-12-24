# Benchmark corpus

This directory describes deliberately small, human-reviewable fixtures. They are not yet a
statistically representative benchmark and must not be used to claim production precision or recall.

Fixtures live in `tests/fixtures/` and are checked against the real Semgrep binary by
`tests/test_rules.py`:

| Fixture | Expected |
| --- | --- |
| `vulnerable_sql.py`, `vulnerable_sql_variants.py` | `sql-string-formatting` |
| `vulnerable_misc.py` | `eval-exec`, `pickle-loads`, `yaml-unsafe-load`, `requests-verify-false` |
| `safe_sql.py`, `safe_misc.py` | no finding |

Example projects for the before/after workflow live in `examples/`
(`vulnerable-app` -> `partially-fixed-app` -> `fixed-app`).

Each rule must eventually have multiple positive, negative, fixed and boundary fixtures across
supported language and framework versions. Expected results must be independently reviewed before
benchmark metrics are published.


## Reproducible rule benchmark

A labelled JSONL corpus now includes positive and negative examples for selected
Python and JavaScript rules. Run it with:

```bash
grepurpl-benchmark --manifest benchmarks/manifest.jsonl --root . --rules rules/semgrep.yml --output benchmark-report.json
```

The report records per-rule TP/FP/FN/TN, precision, recall, false-positive and
false-negative rates, runtime and indeterminate cases. This corpus is a regression
suite, not a representative sample of production repositories. Expand and review
it before making broad detection-quality claims.
