"""Create and verify signed grepurpl provenance and SPDX SBOMs."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from cerbere_flow import __version__
from cerbere_flow.provenance import create_provenance, sign_provenance, verify_provenance
from cerbere_flow.sbom import create_python_sbom


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="grepurpl-attest")
    commands = parser.add_subparsers(dest="command", required=True)
    attest = commands.add_parser("sign-report")
    attest.add_argument("report", type=Path)
    attest.add_argument("--output", type=Path, required=True)
    attest.add_argument("--private-key", type=Path, default=os.environ.get("GREPURPL_SIGNING_KEY"))
    attest.add_argument("--key-id", required=True)
    verify = commands.add_parser("verify-report")
    verify.add_argument("envelope", type=Path)
    verify.add_argument("--public-key", type=Path, required=True)
    sbom = commands.add_parser("sbom")
    sbom.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "sign-report":
            if not args.private_key:
                raise ValueError("Pass --private-key or set GREPURPL_SIGNING_KEY")
            report = json.loads(args.report.read_text(encoding="utf-8"))
            if not isinstance(report, dict):
                raise ValueError("Report must be a JSON object")
            envelope = sign_provenance(
                create_provenance(report),
                Path(args.private_key).read_bytes(),
                key_id=args.key_id,
            )
            rendered = json.dumps(envelope, indent=2, sort_keys=True) + "\n"
            args.output.write_text(rendered, encoding="utf-8")
            return 0
        if args.command == "verify-report":
            envelope = json.loads(args.envelope.read_text(encoding="utf-8"))
            valid = isinstance(envelope, dict) and verify_provenance(
                envelope, args.public_key.read_bytes()
            )
            if not valid:
                print("Signature or report digest verification failed.", file=sys.stderr)
                return 1
            print("Signature and report digest verified.")
            return 0
        sbom_document = create_python_sbom(tool_version=__version__)
        rendered = json.dumps(sbom_document, indent=2, sort_keys=True) + "\n"
        args.output.write_text(rendered, encoding="utf-8")
        return 0
    except (OSError, ValueError) as exc:
        print(f"grepurpl-attest: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
