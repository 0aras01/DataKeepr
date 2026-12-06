"""Command line entry point. `partition-auditor scan SOURCE --out OUTPUT`."""

from __future__ import annotations

import argparse
import sys

from .controller import ScanDatabaseError, run_scan
from .safety import OutputInsideSource, ScanSourceError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="partition-auditor")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Read-only inventory of a partition")
    scan.add_argument("source", help="Drive or directory to audit. Never written to.")
    scan.add_argument("--out", required=True, help="Directory on another disk for the database and reports")
    scan.add_argument("--sha256", choices=("all", "lists"), default="lists")
    scan.add_argument("--no-resume", action="store_true", help="Re-read every file instead of continuing")
    args = parser.parse_args(argv)
    try:
        summary = run_scan(
            args.source,
            args.out,
            resume=not args.no_resume,
            sha256_mode=args.sha256,
        )
    except (OutputInsideSource, ScanSourceError, ScanDatabaseError) as exc:
        print(exc, file=sys.stderr)
        return 2
    print(f"{summary.files} files, {summary.directories} directories, {summary.errors} errors")
    print(f"database: {summary.database}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
