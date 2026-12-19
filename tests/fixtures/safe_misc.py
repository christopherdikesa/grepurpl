import ast
import json

import requests
import yaml


def run(user_input: str, blob: bytes, text: str):
    ast.literal_eval(user_input)
    json.loads(blob)
    yaml.load(text, Loader=yaml.SafeLoader)
    return requests.get("https://example.test", timeout=5)
