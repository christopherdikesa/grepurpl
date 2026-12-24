"""Shared job types, independent of the storage backend."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

MAX_ACTIVE_JOBS_PER_ACTOR = 5


class QuotaExceeded(Exception):
    """The actor already has the maximum number of queued or running audits."""


PUBLIC_ACTOR = "public"  # owner of anonymous audits until a visitor signs in and claims them


class RateLimited(Exception):
    """An anonymous visitor exceeded the scan rate limit."""

    def __init__(self, retry_after: int) -> None:
        super().__init__(f"Rate limited; retry in {retry_after}s")
        self.retry_after = retry_after


@dataclass(frozen=True, slots=True)
class AuditJob:
    audit_id: UUID
    actor_id: str
    source_kind: str
    source_ref: str | None
    upload_path: str | None
    engines: tuple[str, ...]
