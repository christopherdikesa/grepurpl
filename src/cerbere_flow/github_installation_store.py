"""Which GitHub repositories each signed-in user has proven access to."""
from __future__ import annotations

from typing import Any
from uuid import UUID

import psycopg
from psycopg.rows import dict_row

# Access is re-proven through GitHub after this delay, so removed members lose it.
_FRESH = "synced_at > now() - interval '7 days'"


class GitHubInstallationStore:
    """Actor-scoped repository access and one-time connection states."""

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn

    def create_state(self, state_hash: str, actor_id: str, audit_id: UUID | None) -> None:
        with psycopg.connect(self._dsn) as connection:
            connection.execute("DELETE FROM github_connect_states WHERE expires_at < now()")
            connection.execute(
                """
                INSERT INTO github_connect_states (state_hash, actor_id, audit_id, expires_at)
                VALUES (%s, %s, %s, now() + interval '15 minutes')
                """,
                (state_hash, actor_id, audit_id),
            )

    def consume_state(self, state_hash: str, actor_id: str) -> dict[str, Any] | None:
        """Single use, and only by the user who started the connection."""
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            row = connection.execute(
                """
                DELETE FROM github_connect_states
                WHERE state_hash = %s AND actor_id = %s AND expires_at > now()
                RETURNING audit_id
                """,
                (state_hash, actor_id),
            ).fetchone()
        return None if row is None else dict(row)

    def consume_state_for_callback(self, state_hash: str) -> dict[str, Any] | None:
        """Consume a setup callback state and recover its initiating actor."""
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            row = connection.execute(
                """
                DELETE FROM github_connect_states
                WHERE state_hash = %s AND expires_at > now()
                RETURNING actor_id, audit_id
                """,
                (state_hash,),
            ).fetchone()
        return None if row is None else dict(row)

    def merge_installation_repositories(
        self, actor_id: str, installation_id: int, repositories: list[dict[str, Any]]
    ) -> None:
        """Refresh one installation without deleting the user's other installations."""
        with psycopg.connect(self._dsn) as connection, connection.transaction():
            connection.execute(
                "DELETE FROM github_user_repositories WHERE actor_id = %s AND installation_id = %s",
                (actor_id, installation_id),
            )
            for repo in repositories:
                connection.execute(
                    """
                    INSERT INTO github_user_repositories
                        (actor_id, full_name, installation_id, private, default_branch, can_push)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (actor_id, full_name) DO UPDATE SET
                        installation_id = EXCLUDED.installation_id,
                        private = EXCLUDED.private,
                        default_branch = EXCLUDED.default_branch,
                        can_push = EXCLUDED.can_push,
                        synced_at = now()
                    """,
                    (
                        actor_id, repo["full_name"], installation_id, repo["private"],
                        repo["default_branch"], repo["can_push"],
                    ),
                )

    def replace_repositories(self, actor_id: str, repositories: list[dict[str, Any]]) -> None:
        with psycopg.connect(self._dsn) as connection, connection.transaction():
            connection.execute(
                "DELETE FROM github_user_repositories WHERE actor_id = %s", (actor_id,)
            )
            for repo in repositories:
                connection.execute(
                    """
                    INSERT INTO github_user_repositories
                        (actor_id, full_name, installation_id, private, default_branch, can_push)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (actor_id, full_name) DO NOTHING
                    """,
                    (
                        actor_id,
                        repo["full_name"],
                        repo["installation_id"],
                        repo["private"],
                        repo["default_branch"],
                        repo["can_push"],
                    ),
                )

    def list_repositories(self, actor_id: str) -> list[dict[str, Any]]:
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            rows = connection.execute(
                "SELECT full_name, installation_id, private, default_branch, can_push "
                f"FROM github_user_repositories WHERE actor_id = %s AND {_FRESH} "
                "ORDER BY lower(full_name)",
                (actor_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def find_repository(self, actor_id: str, full_name: str) -> dict[str, Any] | None:
        with psycopg.connect(self._dsn, row_factory=dict_row) as connection:
            row = connection.execute(
                "SELECT installation_id, private, can_push FROM github_user_repositories "
                f"WHERE actor_id = %s AND lower(full_name) = lower(%s) AND {_FRESH}",
                (actor_id, full_name),
            ).fetchone()
        return None if row is None else dict(row)
