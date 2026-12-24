"""INTENTIONALLY VULNERABLE demo app for testing grepurpl. Never deploy this code."""
import pickle
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, request

from config import DB_PATH

app = Flask(__name__)


@app.route("/user")
def get_user():
    name = request.args.get("name", "")
    query = "SELECT * FROM users WHERE name = '%s'" % name          # SQL injection
    return str(sqlite3.connect(DB_PATH).execute(query).fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    return subprocess.check_output("ping -c 1 " + host, shell=True)  # command injection


@app.route("/calc")
def calc():
    return str(eval(request.args.get("expr", "1+1")))                # arbitrary code execution


@app.route("/session", methods=["POST"])
def session():
    return str(pickle.loads(request.data))                           # unsafe deserialization


@app.route("/settings", methods=["POST"])
def settings():
    return str(yaml.load(request.data))                              # unsafe YAML loading


@app.route("/fetch")
def fetch():
    return requests.get(request.args["url"], verify=False).text      # TLS verification disabled
