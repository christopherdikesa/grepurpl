import sqlite3


def get_user(cursor: sqlite3.Cursor, user_id: str):
    query = "SELECT * FROM users WHERE id = '%s'" % user_id  # noqa: UP031
    return cursor.execute(query)
