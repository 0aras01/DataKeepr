"""Command line entry point. `partition-auditor scan SOURCE --out OUTPUT`."""

from __future__ import annotations

import argparse
import sys

from .classifier import LLMUnreachable, config_from_rules, list_models, resolve_api_key
from .controller import ScanDatabaseError, run_scan
from .safety import OutputInsideSource, ScanSourceError
from .ui import serve_ui


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="partition-auditor")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Read-only inventory and classification of a partition")
    scan.add_argument("source", help="Drive or directory to audit. Never written to.")
    scan.add_argument("--out", required=True, help="Directory on another disk for the database and reports")
    scan.add_argument("--sha256", choices=("all", "lists"), default="lists")
    scan.add_argument("--no-resume", action="store_true", help="Re-read every file instead of continuing")
    scan.add_argument("--base-url", default="http://127.0.0.1:8888/v1", help="OpenAI-compatible API root")
    scan.add_argument("--model", default=None, help="Pass 1 model id (default qwen3-4b)")
    scan.add_argument("--model-pass2", default=None, help="Pass 2 model id (default qwen3-8b)")
    scan.add_argument("--api-key", default=None, help="Overrides PARTITION_AUDITOR_API_KEY and the Unsloth key file")
    scan.add_argument("--batch-size", type=int, default=20, help="Files per request (1-50)")
    scan.add_argument("--timeout", type=float, default=60, help="Seconds to wait for each model request")
    scan.add_argument("--no-ai", action="store_true", help="Skip the model. Manual-review formats are still flagged.")
    scan.add_argument(
        "--fast",
        action="store_true",
        help="Inventory + rules only: skip content extraction, thumbnails and verbose List 1 markdown",
    )
    models = sub.add_parser("list-models", help="List model ids on the local endpoint")
    models.add_argument("--base-url", default="http://127.0.0.1:8888/v1")
    models.add_argument("--api-key", default=None)
    models.add_argument("--timeout", type=float, default=30)
    ui = sub.add_parser("ui", help="Local page to run a scan and copy KEEP/REVIEW files. Binds to 127.0.0.1 only.")
    ui.add_argument("--out", required=True, help="Existing audit directory")
    ui.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)
    if args.command == "list-models":
        return _list_models(args)
    if args.command == "ui":
        serve_ui(args.out, args.port)
        return 0
    try:
        config = config_from_rules(
            base_url=args.base_url,
            api_key=resolve_api_key(args.api_key),
            model_pass1=args.model,
            model_pass2=args.model_pass2,
            batch_size=args.batch_size,
            timeout=args.timeout,
        )
        summary = run_scan(
            args.source,
            args.out,
            resume=not args.no_resume,
            sha256_mode=args.sha256,
            enable_ai=not args.no_ai,
            ai_config=config,
            mode="fast" if args.fast else "full",
        )
    except (OutputInsideSource, ScanSourceError, ScanDatabaseError) as exc:
        print(exc, file=sys.stderr)
        return 2
    print(f"{summary.files} files, {summary.directories} directories, {summary.errors} errors")
    print(f"database: {summary.database}")
    return 0


def _list_models(args) -> int:
    from .classifier import ClassifierConfig

    config = ClassifierConfig(
        base_url=args.base_url,
        api_key=resolve_api_key(args.api_key),
        timeout=args.timeout,
    )
    try:
        names = list_models(config)
    except LLMUnreachable as exc:
        print(str(exc), file=sys.stderr)
        return 1
    for name in names:
        print(name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
