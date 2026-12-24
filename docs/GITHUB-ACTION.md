# GitHub Actions integration

grepurpl provides a reusable workflow for static checks on pull requests. It
checks out the calling repository, checks out grepurpl's reviewed Semgrep rules,
runs the rules against the caller's source and publishes a SARIF artifact.

Add this workflow to a consuming repository as
`.github/workflows/grepurpl.yml`:

```yaml
name: grepurpl
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  security:
    uses: christopherdikesa/grepurpl/.github/workflows/grepurpl-security.yml@main
```

For stricter supply-chain control, replace `@main` with a reviewed immutable
commit SHA and update it deliberately. The reusable workflow currently uses
Semgrep and the selected local Grepurpl rules only. It is not equivalent to the
full API audit (Trivy/Gitleaks), does not confirm exploitability, and is not a
GitHub App installation. It fails the check when Semgrep reports findings or
cannot complete, and uploads a SARIF file as a workflow artifact. SARIF is not
uploaded to GitHub Code Scanning automatically because that requires the
consumer to grant `security-events: write` permission.

## Release SBOM

The `release-sbom.yml` workflow generates an SPDX 2.3 inventory of the Python
environment on version tags. This is explicitly an environment SBOM, not a
complete source, OS or container image SBOM. To sign it, configure repository
Actions secrets:

- `GREPURPL_SIGNING_KEY`: Ed25519 private key in PEM format.
- `GREPURPL_SIGNING_KEY_ID`: stable identifier for the corresponding public key.

Keep the public key outside the workflow artifact and distribute it through a
trusted channel. Never commit private keys. Without the secrets, the workflow
publishes an unsigned SBOM. An unsigned SBOM is inventory data, not an
authenticity attestation.
