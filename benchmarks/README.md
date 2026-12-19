# Benchmark corpus

This directory contains deliberately small, human-reviewable fixtures. They
are not yet a statistically representative benchmark and must not be used to
claim production precision or recall.

- `tests/fixtures/vulnerable_sql.py`: positive SQL string-formatting fixture.
- `tests/fixtures/safe_sql.py`: negative parameterized-query fixture.

Each rule must eventually have multiple positive, negative, fixed and
boundary fixtures across supported language and framework versions. Expected
results must be independently reviewed before benchmark metrics are published.
