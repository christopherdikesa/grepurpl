import pickle
import sqlite3

import requests
import yaml


def get_user(cursor: sqlite3.Cursor, name: str):
    return cursor.execute("SELECT * FROM users WHERE name = ?", (name,))


def load_session(blob: bytes):
    return pickle.loads(blob)


def load_config(text: str):
    return yaml.safe_load(text)


def fetch(url: str):
    return requests.get(url, timeout=10)


def calculate(expression: str):
    return eval(expression)
