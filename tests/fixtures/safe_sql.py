import sqlite3


def get_user(cursor: sqlite3.Cursor, user_id: str):
    return cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
