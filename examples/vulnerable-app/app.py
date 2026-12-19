import pickle
import sqlite3

import requests
import yaml


def get_user(cursor: sqlite3.Cursor, name: str):
    query = f"SELECT * FROM users WHERE name = '{name}'"
    return cursor.execute(query)


def load_session(blob: bytes):
    return pickle.loads(blob)


def load_config(text: str):
    return yaml.load(text)


def fetch(url: str):
    return requests.get(url, verify=False)


def calculate(expression: str):
    return eval(expression)
