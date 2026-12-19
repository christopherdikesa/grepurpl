# Cerbere Flow

**Evidence-driven security assessment for software repositories.**

Cerbere Flow audits source repositories, reports security signals with traceable evidence, and aims to help teams remediate and verify issues without overstating what a scan proves.

## Non-negotiable principle

A clean scan is not proof that software is secure. A scanner finding is not automatically a confirmed vulnerability. Cerbere must expose what it inspected, what it did not inspect, which checks failed or were skipped, and how each conclusion was reached.

## Current status

This repository is at the foundation stage. The current code contains:

- Typed finding, evidence and rule-coverage domain models.
- A deterministic, experimental observed-risk scoring primitive.
- Initial unit tests.
- Initial architecture, scoring and validation documentation.
- GitHub Actions quality workflow.

No repository scanner, GitHub URL ingestion, vulnerability database, exploit validation, automated remediation or production scoring system is implemented yet.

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

On Windows PowerShell, activate with `.venv\\Scripts\\Activate.ps1`.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Scoring contract](docs/SCORING.md)
- [Validation and benchmark policy](docs/VALIDATION.md)

## Scoring disclaimer

The current `observed-risk-v0.1` model is experimental and internal-only. Its weights are provisional engineering defaults, not an industry standard, CVSS score, compliance result, or validated measure of repository security. It must not be presented as a public security grade until independently labelled benchmarks establish its performance.

## Security

Please do not report security vulnerabilities in public issues. See [SECURITY.md](SECURITY.md) for the responsible disclosure process.

## License

Apache License 2.0. See [LICENSE](LICENSE).
