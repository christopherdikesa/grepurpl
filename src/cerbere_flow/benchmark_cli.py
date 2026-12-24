"""CLI for running the labelled Semgrep rule benchmark."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from cerbere_flow.benchmark import run_semgrep_benchmark


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="grepurpl-benchmark")
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--rules", type=Path, required=True)
    parser.add_argument("--semgrep", default="semgrep")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        report = run_semgrep_benchmark(
            manifest=args.manifest, root=args.root, rules=args.rules, binary=args.semgrep
        )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    has_mismatch = any(case["status"] == "mismatch" for case in report["cases"])\n    return 2 if report["indeterminate_count"] or has_mismatch else 0


if __name__ == "__main__":
    raise SystemExit(main())
