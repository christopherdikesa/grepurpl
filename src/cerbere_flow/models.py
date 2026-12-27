"""Typed domain models shared by scanners, validators and reports.

These models intentionally distinguish a scanner signal from a verified
vulnerability. A finding is not proof of exploitability by itself.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


class FindingStatus(StrEnum):
    DETECTED = "detected"
    CONFIRMED = "confirmed"
    NOT_CONFIRMED = "not_confirmed"
    FALSE_POSITIVE = "false_positive"
    INDETERMINATE = "indeterminate"


@dataclass(frozen=True, slots=True)
class Evidence:
    """Machine-readable provenance for a finding."""

    source: str
    rule_id: str
    scanner_version: str
    commit_sha: str
    evidence_hash: str
    file_path: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    # Stable identity of the signal across revisions (independent of line shifts
    # and of temporary paths). Used to compare a "before" and an "after" audit.
    fingerprint: str | None = None

    def __post_init__(self) -> None:
        required = {
            "source": self.source,
            "rule_id": self.rule_id,
            "scanner_version": self.scanner_version,
            "commit_sha": self.commit_sha,
            "evidence_hash": self.evidence_hash,
        }
        if any(not value.strip() for value in required.values()):
            raise ValueError("Evidence provenance fields must be non-empty")
        if self.start_line is not None and self.start_line < 1:
            raise ValueError("start_line must be >= 1")
        if self.end_line is not None and self.end_line < 1:
            raise ValueError("end_line must be >= 1")
        if (
            self.start_line is not None
            and self.end_line is not None
            and self.end_line < self.start_line
        ):
            raise ValueError("end_line must be >= start_line")


@dataclass(frozen=True, slots=True)
class Finding:
    """Normalized finding; status records the strength of available evidence."""

    finding_id: str
    title: str
    severity: Severity
    status: FindingStatus
    evidence: Evidence
    description: str = ""
    cwe_ids: tuple[str, ...] = ()
    cvss_vector: str | None = None
    # Dependency findings only: what a fixer needs to propose an upgrade.
    package: str | None = None
    installed_version: str | None = None
    fixed_versions: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.finding_id.strip() or not self.title.strip():
            raise ValueError("finding_id and title must be non-empty")
        if self.cvss_vector is not None and not self.cvss_vector.startswith("CVSS:"):
            raise ValueError("cvss_vector must be a CVSS vector string")


@dataclass(frozen=True, slots=True)
class CheckCoverage:
    """Coverage of applicable audit checks, including engines and source scope."""

    applicable_checks: int
    executed_checks: int
    failed_checks: int = 0
    skipped_checks: int = 0

    def __post_init__(self) -> None:
        values = (
            self.applicable_checks,
            self.executed_checks,
            self.failed_checks,
            self.skipped_checks,
        )
        if any(value < 0 for value in values):
            raise ValueError("Check counts cannot be negative")
        if self.executed_checks + self.failed_checks + self.skipped_checks > self.applicable_checks:
            raise ValueError("Check outcomes cannot exceed applicable_checks")
        if self.executed_checks > self.applicable_checks:
            raise ValueError("executed_checks cannot exceed applicable_checks")

    @property
    def execution_ratio(self) -> float | None:
        if self.applicable_checks == 0:
            return None
        return self.executed_checks / self.applicable_checks

    # Compatibility properties for existing Python integrations.
    @property
    def applicable_rules(self) -> int:
        return self.applicable_checks

    @property
    def executed_rules(self) -> int:
        return self.executed_checks

    @property
    def failed_rules(self) -> int:
        return self.failed_checks

    @property
    def skipped_rules(self) -> int:
        return self.skipped_checks


@dataclass(frozen=True, slots=True)
class RuleCoverage:
    """Deprecated compatibility model; new reports use CheckCoverage."""

    applicable_rules: int
    executed_rules: int
    failed_rules: int = 0
    skipped_rules: int = 0

    def __post_init__(self) -> None:
        CheckCoverage(
            self.applicable_rules, self.executed_rules, self.failed_rules, self.skipped_rules
        )

    @property
    def execution_ratio(self) -> float | None:
        if self.applicable_rules == 0:
            return None
        return self.executed_rules / self.applicable_rules

