"""Authorization and evidence semantics for controlled dynamic validation.

This module validates reports from a trusted Cerbere harness. It does not run
repository code and does not turn infrastructure failures into clean results.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum


class ValidationStatus(StrEnum):
    """Outcome of a *harness control* run.

    These values describe the harness's own vulnerable/patched fixtures. They are
    deliberately not named "confirmed": a control run says nothing about whether
    the audited repository is exploitable, and it must never set
    ``FindingStatus.CONFIRMED`` on a customer finding. Only a rule-specific
    reproduction against the audited code may do that.
    """

    CONTROL_VERIFIED = "control_verified"
    CONTROL_NOT_REPRODUCED = "control_not_reproduced"
    INDETERMINATE = "indeterminate"


@dataclass(frozen=True, slots=True)
class AuthorizationGrant:
    """Explicit, revision-scoped permission to run one validation scenario."""

    repository: str
    commit_sha: str
    scenario: str
    approved_by: str
    expires_at: datetime
    authorized: bool


@dataclass(frozen=True, slots=True)
class ValidationEvidence:
    status: ValidationStatus
    repository: str
    commit_sha: str
    scenario: str
    harness_version: str | None
    harness_digest: str | None
    evidence_hash: str | None
    observations: tuple[str, ...]
    reason: str
    # "harness_control": exercised Cerbere's own fixtures only. A future
    # "reproduction" kind will be the only one allowed to confirm a finding.
    kind: str = "harness_control"


def validate_authorization(
    grant: AuthorizationGrant,
    *,
    repository: str,
    commit_sha: str,
    scenario: str,
    now: datetime | None = None,
) -> None:
    """Fail closed unless the grant matches this exact repository revision."""
    current = now or datetime.now(UTC)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("Current time must be timezone-aware")
    if not grant.authorized:
        raise PermissionError("Dynamic validation requires explicit authorization")
    if not grant.approved_by.strip():
        raise PermissionError("Authorization must identify the approver")
    if grant.repository != repository:
        raise PermissionError("Authorization repository does not match")
    if grant.commit_sha != commit_sha:
        raise PermissionError("Authorization commit does not match")
    if grant.scenario != scenario:
        raise PermissionError("Authorization scenario does not match")
    if grant.expires_at.tzinfo is None or grant.expires_at.utcoffset() is None:
        raise PermissionError("Authorization expiry must be timezone-aware")
    if grant.expires_at <= current:
        raise PermissionError("Authorization has expired")


def _indeterminate(
    *,
    repository: str,
    commit_sha: str,
    scenario: str,
    reason: str,
    harness_version: str | None = None,
    harness_digest: str | None = None,
) -> ValidationEvidence:
    return ValidationEvidence(
        status=ValidationStatus.INDETERMINATE,
        repository=repository,
        commit_sha=commit_sha,
        scenario=scenario,
        harness_version=harness_version,
        harness_digest=harness_digest,
        evidence_hash=None,
        observations=(),
        reason=reason,
    )


def interpret_sql_injection_result(
    payload: Mapping[str, object],
    *,
    repository: str,
    commit_sha: str,
    expected_scenario: str = "sql-injection",
) -> ValidationEvidence:
    """Interpret the strict JSON contract emitted by Cerbere's SQL harness.

    Only a reproduced vulnerable baseline followed by a blocked patched case
    confirms remediation. Missing, malformed, or failed observations are
    indeterminate; they are never treated as a clean result.
    """
    version = payload.get("harness_version")
    digest = payload.get("harness_digest")
    if not repository.strip() or not commit_sha.strip() or not expected_scenario.strip():
        return _indeterminate(
            repository=repository,
            commit_sha=commit_sha,
            scenario=expected_scenario,
            reason="Repository, commit, and scenario identifiers must be non-empty.",
        )
    if (
        payload.get("scenario") != expected_scenario
        or payload.get("commit_sha") != commit_sha
        or not isinstance(version, str)
        or not version.strip()
        or not isinstance(digest, str)
        or re.fullmatch(r"sha256:[0-9a-f]{64}", digest) is None
    ):
        return _indeterminate(
            repository=repository,
            commit_sha=commit_sha,
            scenario=expected_scenario,
            reason="Harness identity or source revision is missing or mismatched.",
        )

    baseline = payload.get("baseline")
    patched = payload.get("patched")
    if not isinstance(baseline, Mapping) or not isinstance(patched, Mapping):
        return _indeterminate(
            repository=repository,
            commit_sha=commit_sha,
            scenario=expected_scenario,
            reason="Harness observations are missing or malformed.",
            harness_version=version,
            harness_digest=digest,
        )

    baseline_status = baseline.get("status")
    patched_status = patched.get("status")
    allowed_baseline = {"vulnerable", "not_reproduced"}
    allowed_patched = {"blocked", "vulnerable", "not_reproduced"}
    if baseline_status == "error" or patched_status == "error":
        return _indeterminate(
            repository=repository,
            commit_sha=commit_sha,
            scenario=expected_scenario,
            reason="Harness reported an execution error.",
            harness_version=version,
            harness_digest=digest,
        )
    if baseline_status not in allowed_baseline or patched_status not in allowed_patched:
        return _indeterminate(
            repository=repository,
            commit_sha=commit_sha,
            scenario=expected_scenario,
            reason="Harness returned an unknown or ambiguous observation status.",
            harness_version=version,
            harness_digest=digest,
        )

    observations = (f"baseline:{baseline_status}", f"patched:{patched_status}")
    if baseline_status != "vulnerable":
        status = ValidationStatus.CONTROL_NOT_REPRODUCED
        reason = "The vulnerable baseline was not reproduced by this harness."
    elif patched_status == "blocked":
        status = ValidationStatus.CONTROL_VERIFIED
        reason = "The baseline reproduced the injection and the patched case blocked it."
    else:
        return _indeterminate(
            repository=repository,
            commit_sha=commit_sha,
            scenario=expected_scenario,
            reason="The vulnerable baseline reproduced, but the patched case was not blocked.",
            harness_version=version,
            harness_digest=digest,
        )

    canonical = json.dumps(
        {
            "repository": repository,
            "scenario": expected_scenario,
            "commit_sha": commit_sha,
            "harness_version": version,
            "harness_digest": digest,
            "observations": observations,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return ValidationEvidence(
        status=status,
        repository=repository,
        commit_sha=commit_sha,
        scenario=expected_scenario,
        harness_version=version,
        harness_digest=digest,
        evidence_hash="sha256:" + hashlib.sha256(canonical).hexdigest(),
        observations=observations,
        reason=reason,
    )
