"""Private persistence for one-time GitHub App setup callbacks and installations."""
from __future__ import annotations

from typing import Any
from uuid import UUID

import psycopg
from psycopg.rows import dict_row


class GitHubInstallationStore:
    """Store actor-scoped installation mappings and short-lived callback state."""

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn

    def create_pending_setup(
        self,
        *,
        state_hash: str,
        actor_id: str,
        repository: str,
        audit_id: str,
    ) -> None:
        owner, name = repository.split("/", 1)
        with psycopg.connect(self._dsn) as connection:
            connection.execute(
                """
                INSERT INTO github_app_setup_states
                    (state_hash, actor_id, repository_owner, repository_name, audit_id, expires_at)
                VALUES (%s, %s, %s, %s, %s, now() + interval '15 minutes')
                """,
                (state_hash, actor_id, owner, name, UUID(audit_id)),
            )

    def consume_pending_setup(self, state_hash: str) -> dict[str, Any] | None:
        """Atomically consume a valid, unexpired callback state exactly once."""
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            row = connection.execute(
                """
                DELETE FROM github_app_setup_states
                WHERE state_hash = %s AND expires_at > now()
                RETURNING actor_id, repository_owner, repository_name, audit_id
                """,
                (state_hash,),
            ).fetchone()
        return dict(row) if row is not None else None

    def save_installation(
        self,
        *,
        actor_id: str,
        account_login: str,
        account_id: int,
        installation_id: int,
    ) -> None:
        with psycopg.connect(self._dsn) as connection:
            connection.execute(
                """
                INSERT INTO github_app_installations
                    (actor_id, account_login, account_id, installation_id, updated_at)
                VALUES (%s, %s, %s, %s, now())
                ON CONFLICT (actor_id, account_login) DO UPDATE SET
                    account_id = EXCLUDED.account_id,
                    installation_id = EXCLUDED.installation_id,
                    updated_at = now()
                """,
                (actor_id, account_login, account_id, installation_id),
            )
