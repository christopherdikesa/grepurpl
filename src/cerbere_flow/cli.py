"""Command-line entry points: ``cerbere-audit`` and ``cerbere-compare``."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path

from cerbere_flow import __version__
from cerbere_flow.audit import (
    audit_directory,
    audit_public_repository,
    audit_zip_archive,
    report_to_dict,
)
from cerbere_flow.github import fetch_public_repository
from cerbere_flow.pullrequest import open_pull_request
from cerbere_flow.remediate import RemediationOutcome, remediate_directory
from cerbere_flow.repository import parse_public_github_url
from cerbere_flow.sources import extract_zip_archive
from cerbere_flow.verify import compare_reports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cerbere-audit",
        description="Run a static-only, evidence-oriented audit of a public GitHub "
        "repository, an uploaded ZIP archive or a local folder.",
    )
    parser.add_argument("--version", action="version", version=f"cerbere-flow {__version__}")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "repository_url", nargs="?", help="Public https://github.com/OWNER/REPOSITORY URL"
    )
    source.add_argument("--zip", type=Path, dest="zip_path", help="Audit an uploaded .zip archive")
    source.add_argument("--path", type=Path, dest="directory", help="Audit a local folder")
    parser.add_argument(
        "--rules",
        type=Path,
        default=Path("rules/semgrep.yml"),
        help="Path to the local, reviewed Semgrep ruleset",
    )
    parser.add_argument(
        "--engines",
        default="semgrep,trivy,osv,gitleaks,hardening,checkov,zizmor",
        help=(
            "Comma-separated engines to run (semgrep,trivy,osv,gitleaks,hardening,checkov,zizmor). "
            "A deselected engine keeps the numeric score withheld."
        ),
    )
    parser.add_argument("--output", type=Path, help="Write JSON report to this path")
    return parser


def build_compare_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cerbere-compare",
        description="Verify a fix: compare a 'before' and an 'after' audit report.",
    )
    parser.add_argument("before", type=Path, help="JSON report of the original code")
    parser.add_argument("after", type=Path, help="JSON report of the fixed code")
    parser.add_argument("--output", type=Path, help="Write JSON result to this path")
    return parser


def build_fix_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cerbere-fix",
        description="Propose dependency fixes, re-audit the patched copy and prove the result. "
        "Your files are never modified.",
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("repository_url", nargs="?", help="Public GitHub repository URL")
    source.add_argument("--zip", type=Path, dest="zip_path", help="Source .zip archive")
    source.add_argument("--path", type=Path, dest="directory", help="Local folder")
    parser.add_argument("--rules", type=Path, default=Path("rules/semgrep.yml"))
    parser.add_argument("--engines", default="semgrep,trivy,gitleaks")
    parser.add_argument("--patch-out", type=Path, help="Write the unified diff to this file")
    parser.add_argument("--output", type=Path, help="Write the JSON result to this path")
    parser.add_argument(
        "--open-pr",
        action="store_true",
        help="Open a draft pull request (GitHub URL only; token in CERBERE_GITHUB_TOKEN)",
    )
    return parser


def _outcome_to_dict(outcome: RemediationOutcome) -> dict[str, object]:
    return {
        "ready_for_pr": outcome.ready_for_pr,
        "reasons_not_ready": list(outcome.reasons_not_ready),
        "applied": [asdict(f) for f in outcome.proposal.applied],
        "verified": [
            f"{f.package} {f.from_version} -> {f.to_version}" for f in outcome.verified_fixes
        ],
        "skipped": [asdict(s) for s in outcome.proposal.skipped],
        "comparison": asdict(outcome.comparison) if outcome.comparison else None,
        "diff": outcome.diff,
    }


def fix_main(argv: list[str] | None = None) -> int:
    args = build_fix_parser().parse_args(argv)
    engines = tuple(part.strip() for part in args.engines.split(",") if part.strip())
    try:
        if args.open_pr and not args.repository_url:
            raise ValueError("--open-pr requires a GitHub repository URL")
        token = os.environ.get("CERBERE_GITHUB_TOKEN", "")
        if args.open_pr and not token.strip():
            raise ValueError("Set CERBERE_GITHUB_TOKEN to open a pull request")
        repository = parse_public_github_url(args.repository_url) if args.repository_url else None
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            if args.zip_path:
                extract_zip_archive(args.zip_path, source)
            elif repository:
                fetch_public_repository(repository, source)
            else:
                source = args.directory
            outcome = remediate_directory(source, rules_path=args.rules, engines=engines)
        result = _outcome_to_dict(outcome)
        if args.patch_out and outcome.diff:
            args.patch_out.write_text(outcome.diff, encoding="utf-8")
        if args.open_pr and repository and outcome.ready_for_pr:
            pull = open_pull_request(repository, outcome, token=token)
            result["pull_request"] = asdict(pull)
        _emit(result, args.output)
        return 0 if outcome.ready_for_pr else 2
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"cerbere-fix: {exc}", file=sys.stderr)
        return 1


def _emit(data: object, output: Path | None) -> None:
    rendered = json.dumps(data, indent=2, ensure_ascii=False, default=str)
    if output:
        output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    engines = tuple(part.strip() for part in args.engines.split(",") if part.strip())
    try:
        if args.zip_path:
            report = audit_zip_archive(args.zip_path, rules_path=args.rules, engines=engines)
        elif args.directory:
            report = audit_directory(args.directory, rules_path=args.rules, engines=engines)
        else:
            report = audit_public_repository(
                args.repository_url, rules_path=args.rules, engines=engines
            )
        _emit(report_to_dict(report), args.output)
        return 0 if report.score.score_status == "ready" else 2
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"cerbere-audit: {exc}", file=sys.stderr)
        return 1


def compare_main(argv: list[str] | None = None) -> int:
    args = build_compare_parser().parse_args(argv)
    try:
        before = json.loads(args.before.read_text(encoding="utf-8"))
        after = json.loads(args.after.read_text(encoding="utf-8"))
        if not isinstance(before, dict) or not isinstance(after, dict):
            raise ValueError("Report files must contain a JSON object")
        result = compare_reports(before, after)
        _emit(asdict(result), args.output)
        return 0 if result.status == "verified" else 2
    except (ValueError, OSError) as exc:
        print(f"cerbere-compare: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
