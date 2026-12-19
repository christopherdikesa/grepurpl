# Validation and benchmark policy

## Finding lifecycle

A scanner output begins as a **detected** signal. It can move to:

- **confirmed**: independent evidence meets the documented rule-specific bar.
- **not_confirmed**: validation did not reproduce the suspected condition.
- **false_positive**: review establishes that the rule does not apply.
- **indeterminate**: available evidence is insufficient or validation failed.

A timeout, missing dependency, unsupported language or failed validator is
never evidence that a finding is absent.

## Rule quality measurements

Every rule should be evaluated against a labelled corpus containing:

- Positive fixtures with the vulnerable pattern.
- Negative fixtures that look similar but are safe.
- Fixed fixtures demonstrating a valid remediation.
- Boundary fixtures for parser errors, framework versions and configuration.

Track per rule and language:

- True positives and false positives.
- False negatives and true negatives.
- Precision and recall.
- False-positive and false-negative rates.
- Runtime, memory use and timeout rate.
- Percentage of cases that remain indeterminate.

A benchmark must document fixture provenance, expected result, reviewer,
rule version and commit. Do not tune and evaluate on the same hidden test set.

## Confirmation policy

Static pattern matches are detections, not proof of exploitability.
Confirmation criteria must be specific to the vulnerability class.
Dynamic checks must be authorized, isolated, non-destructive and repeatable.

## Release policy

A rule cannot be advertised as production-grade until its benchmark results,
limitations and supported contexts are documented and reviewed.
A global product score cannot be advertised as calibrated until the scoring
model itself is evaluated against an independently labelled benchmark set.
