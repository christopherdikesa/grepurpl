"""Command-line entry point for public repository static audits."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from cerbere_flow.audit import audit_public_repository, report_to_dict


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cerbere-audit",
        description="Run a static-only evidence-oriented audit of a public GitHub repository.",
    )
    parser.add_argument("repository_url", help="Public https://github.com/OWNER/REPOSITORY URL")
    parser.add_argument(
        "--rules",
        type=Path,
        default=Path("rules/semgrep.yml"),
        help="Path to the local, reviewed Semgrep ruleset",
    )
    parser.add_argument("--output", type=Path, help="Write JSON report to this path")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        report = audit_public_repository(args.repository_url, rules_path=args.rules)
        rendered = json.dumps(report_to_dict(report), indent=2, ensure_ascii=False, default=str)
        if args.output:
            args.output.write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)
        return 0 if report.score.score_status == "ready" else 2
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"cerbere-audit: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
