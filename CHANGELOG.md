# Changelog

## 0.3.0

### Added
- Gitleaks secret-scanning engine (`--engines semgrep,trivy,gitleaks`, default all three).
  Secret values are redacted at the source and discarded; findings carry a secret-free fingerprint
  so leaks participate in `cerbere-compare`.
- Real-binary integration tests for Gitleaks (skipped when the binary is absent); CI installs a
  pinned, checksum-verified Gitleaks.

### Changed
- Default engine set now includes Gitleaks; a missing Gitleaks keeps the numeric score withheld
  (status `unavailable`), like a missing Trivy.
- Internal: shared subprocess runner for object- and array-shaped JSON output.

## 0.2.0

### Added
- ZIP archive ingestion (`--zip`) with zip-slip, zip-bomb, symlink and encrypted-entry protection.
- Local folder audits (`--path`) through an isolated, symlink-free copy.
- `cerbere-compare`: before/after remediation verification with an effectiveness percentage.
- `--engines` to choose engines; a deselected engine keeps the numeric score withheld.
- Stable finding `fingerprint` in evidence; report `schema_version` and `rules_digest`.
- Four Semgrep rules: `eval`/`exec`, `pickle`, `yaml.load`, `requests(verify=False)`.
- `GITHUB_TOKEN` support to raise the GitHub API rate limit; `CERBERE_TRIVY_CACHE_DIR`.
- Rule benchmark test that runs the real Semgrep against positive/negative fixtures.

### Fixed
- Semgrep/Trivy installed in a virtualenv were reported as "unavailable" because analyzers were
  looked up with a hard-coded minimal `PATH`.
- The SQL rule did not detect its own vulnerable fixture (query built in a variable, f-strings).
- Finding ids contained the random temporary workspace path, so reports were not reproducible;
  file paths are now repository-relative.
- Trivy: the same CVE in two manifests produced duplicate ids and crashed scoring; a clean scan with
  no `Results` key was misreported as an error.
- Semgrep parse/rule errors are now a `partial_failure` instead of `success`.
- Tool versions were always recorded as `unknown`; they are now detected.
- GitHub HTTP errors (rate limit, renamed or missing repo) raised raw tracebacks; they are now clear
  messages with hints.
- Trivy could not find an out-of-band database because `HOME` was forced to `/tmp`.
