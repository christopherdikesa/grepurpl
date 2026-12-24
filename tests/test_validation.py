from datetime import UTC, datetime, timedelta

import pytest

from cerbere_flow.validation import (
    AuthorizationGrant,
    ValidationStatus,
    interpret_sql_injection_result,
    validate_authorization,
)

REPO = "owner/project"
COMMIT = "a" * 40
NOW = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)


def grant(**overrides: object) -> AuthorizationGrant:
    values: dict[str, object] = {
        "repository": REPO,
        "commit_sha": COMMIT,
        "scenario": "sql-injection",
        "approved_by": "security-owner",
        "expires_at": NOW + timedelta(minutes=10),
        "authorized": True,
    }
    values.update(overrides)
    return AuthorizationGrant(**values)  # type: ignore[arg-type]


def payload(baseline: str = "vulnerable", patched: str = "blocked") -> dict[str, object]:
    return {
        "scenario": "sql-injection",
        "commit_sha": COMMIT,
        "harness_version": "0.1.0",
        "harness_digest": "sha256:" + "b" * 64,
        "baseline": {"status": baseline},
        "patched": {"status": patched},
    }


def test_authorization_is_bound_to_exact_revision_and_scenario() -> None:
    validate_authorization(
        grant(), repository=REPO, commit_sha=COMMIT,
        scenario="sql-injection", now=NOW,
    )
    with pytest.raises(PermissionError, match="commit"):
        validate_authorization(
            grant(), repository=REPO, commit_sha="c" * 40,
            scenario="sql-injection", now=NOW,
        )
    with pytest.raises(PermissionError, match="scenario"):
        validate_authorization(
            grant(), repository=REPO, commit_sha=COMMIT,
            scenario="other", now=NOW,
        )


def test_authorization_fails_closed_for_denied_or_expired_grants() -> None:
    with pytest.raises(PermissionError, match="explicit authorization"):
        validate_authorization(
            grant(authorized=False), repository=REPO, commit_sha=COMMIT,
            scenario="sql-injection", now=NOW,
        )
    with pytest.raises(PermissionError, match="expired"):
        validate_authorization(
            grant(expires_at=NOW), repository=REPO, commit_sha=COMMIT,
            scenario="sql-injection", now=NOW,
        )


def test_vulnerable_then_blocked_is_confirmed_with_evidence_hash() -> None:
    result = interpret_sql_injection_result(
        payload(), repository=REPO, commit_sha=COMMIT,
    )
    assert result.status is ValidationStatus.CONTROL_VERIFIED
    assert result.evidence_hash is not None
    assert result.observations == ("baseline:vulnerable", "patched:blocked")


def test_non_reproduction_is_not_confirmed_not_clean() -> None:
    result = interpret_sql_injection_result(
        payload(baseline="not_reproduced"), repository=REPO, commit_sha=COMMIT,
    )
    assert result.status is ValidationStatus.CONTROL_NOT_REPRODUCED
    assert "not reproduced" in result.reason


@pytest.mark.parametrize(
    ("baseline", "patched"),
    [("vulnerable", "error"), ("vulnerable", "unknown"), ("error", "blocked")],
)
def test_errors_and_ambiguous_results_are_indeterminate(
    baseline: str, patched: str,
) -> None:
    result = interpret_sql_injection_result(
        payload(baseline, patched), repository=REPO, commit_sha=COMMIT,
    )
    assert result.status is ValidationStatus.INDETERMINATE
    assert result.evidence_hash is None


def test_wrong_commit_or_missing_harness_identity_is_indeterminate() -> None:
    wrong_revision = payload()
    wrong_revision["commit_sha"] = "d" * 40
    result = interpret_sql_injection_result(
        wrong_revision, repository=REPO, commit_sha=COMMIT,
    )
    assert result.status is ValidationStatus.INDETERMINATE
    missing_digest = payload()
    missing_digest.pop("harness_digest")
    result = interpret_sql_injection_result(
        missing_digest, repository=REPO, commit_sha=COMMIT,
    )
    assert result.status is ValidationStatus.INDETERMINATE



def test_evidence_hash_is_bound_to_repository_identity() -> None:
    first = interpret_sql_injection_result(
        payload(), repository=REPO, commit_sha=COMMIT,
    )
    second = interpret_sql_injection_result(
        payload(), repository="another/project", commit_sha=COMMIT,
    )
    assert first.status is ValidationStatus.CONTROL_VERIFIED
    assert second.status is ValidationStatus.CONTROL_VERIFIED
    assert first.evidence_hash != second.evidence_hash


@pytest.mark.parametrize("digest", ["", "sha256:xyz", "sha256:" + "A" * 64])
def test_malformed_harness_digest_is_indeterminate(digest: str) -> None:
    malformed = payload()
    malformed["harness_digest"] = digest
    result = interpret_sql_injection_result(
        malformed, repository=REPO, commit_sha=COMMIT,
    )
    assert result.status is ValidationStatus.INDETERMINATE
    assert result.evidence_hash is None


def test_empty_repository_identity_is_indeterminate() -> None:
    result = interpret_sql_injection_result(
        payload(), repository=" ", commit_sha=COMMIT,
    )
    assert result.status is ValidationStatus.INDETERMINATE
    assert result.evidence_hash is None
