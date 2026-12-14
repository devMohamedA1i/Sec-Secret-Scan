"""CLI for sec-secret-scan."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import scan_diff, scan_path, scan_text, to_sarif


def build_parser():
    p = argparse.ArgumentParser(
        prog="sec-secret-scan",
        description="Scan for credentials with text, diff, and SARIF output.",
    )
    sub = p.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan files or stdin")
    scan.add_argument("paths", nargs="*", type=Path)
    scan.add_argument("--allowlist", default="", help="comma-separated substrings to allow")
    scan.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    scan.add_argument("--fail-on-findings", action="store_true")
    diff = sub.add_parser("diff", help="scan added lines from a unified diff on stdin")
    diff.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    diff.add_argument("--fail-on-findings", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _emit(findings, fmt):
    if fmt == "sarif":
        print(json.dumps(to_sarif(findings), indent=2))
    elif fmt == "json":
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        for finding in findings:
            print(f"{finding.path}:{finding.line}: {finding.kind} {finding.fingerprint_value}")
        print(f"findings: {len(findings)}")


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "diff":
            findings = scan_diff(sys.stdin.read())
        elif args.paths:
            allow = [x.strip() for x in args.allowlist.split(",") if x.strip()]
            findings = []
            for path in args.paths:
                findings.extend(scan_path(path, allowlist=allow))
        else:
            findings = scan_text(sys.stdin.read())
        _emit(findings, args.format)
        return 1 if args.fail_on_findings and findings else 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
