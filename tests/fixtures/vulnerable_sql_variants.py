def by_name(cursor, name: str):
    return cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)  # noqa: UP031


def by_format(cursor, name: str):
    query = f"SELECT * FROM users WHERE name = '{name}'"
    return cursor.execute(query)


def by_fstring(cursor, name: str):
    query = f"SELECT * FROM users WHERE name = '{name}'"
    return cursor.execute(query)


def by_inline_fstring(cursor, name: str):
    return cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")
