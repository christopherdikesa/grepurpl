#!/usr/bin/env python3
"""Cerbere-owned SQL injection control harness; uses only Python's stdlib."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys

HARNESS_VERSION = "0.1.0"
INJECTION_INPUT = "' OR '1'='1"


def run_baseline() -> str:
    connection = sqlite3.connect(":memory:")
    try:
        connection.execute("CREATE TABLE users (username TEXT NOT NULL)")
        connection.executemany(
            "INSERT INTO users (username) VALUES (?)",
            [("alice",), ("bob",)],
        )
        query = f"SELECT username FROM users WHERE username = '{INJECTION_INPUT}'"
        rows = connection.execute(query).fetchall()
        return "vulnerable" if len(rows) == 2 else "not_reproduced"
    finally:
        connection.close()


def run_patched() -> str:
    connection = sqlite3.connect(":memory:")
    try:
        connection.execute("CREATE TABLE users (username TEXT NOT NULL)")
        connection.executemany(
            "INSERT INTO users (username) VALUES (?)",
            [("alice",), ("bob",)],
        )
        rows = connection.execute(
            "SELECT username FROM users WHERE username = ?",
            (INJECTION_INPUT,),
        ).fetchall()
        return "blocked" if not rows else "vulnerable"
    finally:
        connection.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scenario", choices=("sql-injection",), required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--commit-sha", required=True)
    parser.add_argument("--harness-digest", required=True)
    args = parser.parse_args()
    try:
        baseline = run_baseline()
        patched = run_patched()
        report = {
            "scenario": args.scenario,
            "repository": args.repository,
            "commit_sha": args.commit_sha,
            "harness_version": HARNESS_VERSION,
            "harness_digest": args.harness_digest,
            "baseline": {"status": baseline},
            "patched": {"status": patched},
        }
        print(json.dumps(report, sort_keys=True, separators=(",", ":")))
        return 0
    except (sqlite3.Error, ValueError) as exc:
        print(
            json.dumps({
                "scenario": args.scenario,
                "repository": args.repository,
                "commit_sha": args.commit_sha,
                "harness_version": HARNESS_VERSION,
                "harness_digest": args.harness_digest,
                "baseline": {"status": "error"},
                "patched": {"status": "error"},
                "error_type": type(exc).__name__,
            }),
            file=sys.stdout,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
