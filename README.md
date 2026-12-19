# Cerbere Flow

**Evidence-driven security assessment for software repositories.**

Cerbere Flow audits public GitHub repositories and reports security signals with traceable evidence. Its first implementation is a static-only Python audit pipeline.

## Non-negotiable principle

A clean scan is not proof that software is secure. A scanner finding is not automatically a confirmed vulnerability. Cerbere exposes what it inspected, what it did not inspect, which checks failed or were skipped, and how each conclusion was reached.

## Current implementation

- Strict public GitHub URL validation.
- Bounded GitHub REST retrieval pinned to an immutable commit SHA.
- Repository file and language inventory.
- Local-rule Semgrep static analysis.
- Trivy filesystem dependency vulnerability adapter.
- Normalized findings with scanner provenance, commit SHA, file/line and evidence hash.
- Explicit engine and coverage states; incomplete assessments withhold numeric scores.
- JSON CLI report.
- Initial labelled fixtures and precision/recall benchmark metric primitives.

Not yet implemented: Gitleaks integration, dynamic validation, authenticated private-repository access, automated remediation/PRs, hosted API/dashboard and production-calibrated scoring.

## Safety boundaries

- Repository code, build scripts, package hooks and tests are never executed.
- Only canonical public GitHub HTTPS repository URLs are accepted.
- Tree truncation is rejected; per-file, total-size and file-count limits apply.
- Semgrep uses the checked-in local ruleset, not remote rule downloads at audit time.
- Trivy is configured for offline database use. A missing/stale database must not be interpreted as a clean result.
- Production deployment must run analyzers in disposable, resource-limited, network-isolated workers.

## Development

Requires Python 3.11 or newer.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
pytest
ruff check .
mypy src
```

Install Trivy separately and provision its vulnerability database out of band. Semgrep is installed with the development extra.

Run an audit from the repository root:

```bash
cerbere-audit https://github.com/OWNER/REPOSITORY --rules rules/semgrep.yml --output report.json
```

Exit code 0 means the assessment reached a score-ready state, 2 means the report was produced but is incomplete or has unresolved signals, and 1 means the audit could not be completed.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Repository ingestion](docs/REPOSITORY-INGESTION.md)
- [Analysis engines](docs/ENGINES.md)
- [Scoring contract](docs/SCORING.md)
- [Validation and benchmark policy](docs/VALIDATION.md)
- [Benchmark corpus](benchmarks/README.md)

## Scoring disclaimer

The `observed-risk-v0.1` model is experimental and internal-only. Its weights are provisional engineering defaults, not an industry standard, CVSS score, compliance result, or validated measure of repository security. It must not be presented as a public security grade until independently labelled benchmarks establish its performance.

## Security

Please do not report security vulnerabilities in public issues. See [SECURITY.md](SECURITY.md) for the responsible disclosure process.

## License

Apache License 2.0. See [LICENSE](LICENSE).
