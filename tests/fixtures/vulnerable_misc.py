import pickle

import requests
import yaml


def run(user_input: str, blob: bytes, text: str):
    eval(user_input)
    pickle.loads(blob)
    yaml.load(text)
    return requests.get("https://example.test", verify=False)
