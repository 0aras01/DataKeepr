"""Command line entry point. `DataKeepr scan SOURCE --out OUTPUT`."""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

from .benchmark import format_benchmark, run_benchmark
from .classifier import LLMUnreachable, config_from_rules, list_models, resolve_api_key
from .controller import ConsoleLog, ScanDatabaseError, run_scan
from .export import ExportJob, ExportRequestError, ExportSettings
from .report import rebuild_reports
from .safety import OutputInsideSource, ScanSourceError
from .ui import serve_ui

_FORMAT = argparse.RawDescriptionHelpFormatter


def _examples(*lines: str) -> str:
    return "examples:\n" + "\n".join(f"  {line}" for line in lines)


def _model_override(value: str | None) -> str | None:
    """Empty/whitespace CLI model ids mean \"use the rules-file default\" (None = no override)."""
    return value.strip() or None if value else None


def _io_workers(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer from 1 to 32") from exc
    if not 1 <= number <= 32:
        raise argparse.ArgumentTypeError("must be from 1 to 32")
    return number


def _add_scan_settings(parser: argparse.ArgumentParser) -> None:
    """Scan settings shared by `scan` and `ui` (where they fill the page's scan form)."""
    parser.add_argument(
        "--sha256",
        choices=("all", "lists"),
        default="lists",
        help="all hashes every file; lists (default) hashes files that land on a report",
    )
    parser.add_argument("--no-resume", action="store_true", help="Re-read every file instead of continuing")
    parser.add_argument("--base-url", default="http://127.0.0.1:8888/v1", help="OpenAI-compatible API root")
    parser.add_argument("--model", default=None, help="Pass 1 model id. Empty uses the rules-file default.")
    parser.add_argument(
        "--model-pass2",
        default=None,
        help="Pass 2 model id, used only for files still uncertain. Empty uses the rules-file default.",
    )
    parser.add_argument("--api-key", default=None, help="Overrides PARTITION_AUDITOR_API_KEY and the Unsloth key file")
    parser.add_argument("--batch-size", type=int, default=10, help="Files per model request (1-50, default 10)")
    parser.add_argument("--timeout", type=float, default=60, help="Seconds to wait for each model request (default 60)")
    parser.add_argument("--temperature", type=float, default=None, help="Sampling temperature for model requests (default 0)")
    parser.add_argument(
        "--temperature-pass2",
        type=float,
        default=None,
        help="Temperature for the pass-2 model, which also runs the folder pass (default: --temperature)",
    )
    parser.add_argument(
        "--parallel-requests",
        type=int,
        default=None,
        help="Model requests sent at once (1-8, default 1). A remote gateway may take 4; a local GPU server gains nothing.",
    )
    parser.add_argument(
        "--io-workers",
        type=_io_workers,
        default=None,
        help="Files whose header and hash are read at once during the walk (1-32, default 4). Only full and --no-ai scans read file content; --fast and --sha256 lists mostly do not, so it has little effect there.",
    )
    parser.add_argument(
        "--folder-provider",
        choices=("chat", "jev"),
        default=None,
        help="Folder pass: chat (default, the pass-2 model) or jev (TypeSafe Jev). Jev needs typesafe-sdk "
        "and TYPESAFE_API_KEY.",
    )
    parser.add_argument(
        "--jev-model",
        default=None,
        help="Jev model id for --folder-provider jev. Empty uses the rules-file default (jev-latest).",
    )
    parser.add_argument("--no-ai", action="store_true", help="Skip the model. Rules still run; manual-review formats stay flagged.")


def _form_preset(args: argparse.Namespace) -> dict:
    """The scan settings given to `ui`. Left-out ones are absent, so the page keeps its remembered values."""
    given = {
        "source": args.source,
        "sha256": args.sha256,
        "base_url": args.base_url,
        "model": args.model,
        "model_pass2": args.model_pass2,
        "batch_size": args.batch_size,
        "timeout": args.timeout,
        "temperature": args.temperature,
        "temperature_pass2": args.temperature_pass2,
        "parallel_requests": args.parallel_requests,
        "io_workers": args.io_workers,
        "folder_provider": args.folder_provider,
        "jev_model": args.jev_model,
    }
    preset = {key: value for key, value in given.items() if value is not None}
    if args.no_resume:
        preset["resume"] = False
    if args.no_ai:
        preset["no_ai"] = True
    return preset


def _default_audit_out() -> Path:
    """Where a double-clicked DataKeepr keeps its audit: %LOCALAPPDATA%\\DataKeepr\\audit."""
    base = os.environ.get("LOCALAPPDATA")
    root = Path(base) if base else Path.home() / "AppData" / "Local"
    return root / "DataKeepr" / "audit"


def _open_page() -> int:
    try:
        serve_ui(_default_audit_out())
    except OSError as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        return _open_page()
    parser = argparse.ArgumentParser(
        prog="DataKeepr",
        description="Read-only audit of a partition. Nothing on the source is written, moved, or renamed.",
        epilog=_examples(
            "DataKeepr scan D:\\ --out E:\\audit",
            "DataKeepr scan D:\\ --out E:\\audit --no-ai --fast",
            "DataKeepr list-models",
            "DataKeepr ui --out E:\\audit",
            "DataKeepr benchmark --out E:\\bench",
            "DataKeepr export --out E:\\audit --to F:\\rescue --select list1",
            "DataKeepr help scan",
        ),
        formatter_class=_FORMAT,
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser(
        "scan",
        help="Inventory and classify a partition. The source is only read.",
        description=(
            "Walk a drive or folder, classify files, and write the database and reports under --out. "
            "The source is never written. --out must not be inside the source."
        ),
        epilog=_examples(
            "DataKeepr scan D:\\ --out E:\\audit",
            "DataKeepr scan D:\\Tree --out E:\\audit --no-ai --fast",
            "DataKeepr scan D:\\ --out E:\\audit --sha256 all --no-resume",
            "DataKeepr scan D:\\ --out E:\\audit --folder-provider jev",
        ),
        formatter_class=_FORMAT,
    )
    scan.add_argument("source", metavar="SOURCE", help="Drive or directory to audit. Never written to.")
    scan.add_argument("--out", required=True, help="Directory on another disk for the database and reports")
    _add_scan_settings(scan)
    scan.add_argument(
        "--fast",
        action="store_true",
        help="Inventory and rules only: skip content extraction, thumbnails, and verbose List 1 markdown",
    )
    models = sub.add_parser(
        "list-models",
        help="List model ids on the local endpoint.",
        description="Print one model id per line from the OpenAI-compatible endpoint.",
        epilog=_examples(
            "DataKeepr list-models",
            "DataKeepr list-models --base-url http://127.0.0.1:8888/v1",
        ),
        formatter_class=_FORMAT,
    )
    models.add_argument("--base-url", default="http://127.0.0.1:8888/v1", help="OpenAI-compatible API root")
    models.add_argument("--api-key", default=None, help="Overrides PARTITION_AUDITOR_API_KEY and the Unsloth key file")
    models.add_argument("--timeout", type=float, default=30, help="Seconds to wait for the model list (default 30)")
    ui = sub.add_parser(
        "ui",
        help="Local page to run a scan, mark files and export them. Binds to 127.0.0.1 only.",
        description=(
            "Open a page on this computer. It can start a scan, record which files you keep, and export files. "
            "It cannot delete, move, or rename anything on the scanned disk. "
            "The scan options fill the page's scan form each time it opens; options left out keep the values "
            "the page remembers. --api-key stays in this program and is never sent to the page."
        ),
        epilog=_examples(
            "DataKeepr ui --out E:\\audit",
            "DataKeepr ui --out E:\\audit --port 8765",
            "DataKeepr ui --out E:\\audit --source D:\\ --model qwen3-4b --model-pass2 qwen3-8b",
        ),
        formatter_class=_FORMAT,
    )
    ui.add_argument("--out", required=True, help="Audit directory for the database, reports, and export log")
    ui.add_argument("--port", type=int, default=None, help="Port on 127.0.0.1 (default: the first free one from 8765)")
    ui.add_argument("--source", default=None, help="Drive or directory for the scan form. Never written to.")
    _add_scan_settings(ui)
    # Options left out stay None, so they do not overwrite what the page remembers.
    ui.set_defaults(sha256=None, base_url=None, batch_size=None, timeout=None)
    bench = sub.add_parser(
        "benchmark",
        help="Time a scan. A given source is only read.",
        description=(
            "Time one scan and print files per second plus phase timings. "
            "A given source is only read. Without --source, a temporary tree is created and then deleted. "
            "The model is not called. --out must not be inside the source."
        ),
        epilog=_examples(
            "DataKeepr benchmark --out E:\\bench",
            "DataKeepr benchmark --out E:\\bench --files 2000",
            "DataKeepr benchmark --source D:\\Tree --out E:\\bench",
        ),
        formatter_class=_FORMAT,
    )
    bench.add_argument("--out", required=True, help="Directory on another disk for the timing report and scan output")
    bench.add_argument("--source", default=None, help="Drive or folder to time. Only read. Omit it to time a temporary tree.")
    bench.add_argument("--files", type=int, default=None, help="Files in the temporary tree (default 200). Not used with --source.")
    modes = bench.add_mutually_exclusive_group()
    modes.add_argument("--fast", action="store_true", help="Inventory and rules only. This is the default.")
    modes.add_argument("--full", action="store_true", help="Include content extraction and full reports.")
    report = sub.add_parser(
        "report",
        help="Write the reports again from the database, with the owner's decisions.",
        description=(
            "Read the audit database under --out and rewrite the report files there "
            "(keep_review.md, files.csv, report.html and the others) with the keep / not needed marks. "
            "The scanned source is not touched. Do not run it while a scan writes to the same folder."
        ),
        epilog=_examples("DataKeepr report --out E:\\audit"),
        formatter_class=_FORMAT,
    )
    report.add_argument("--out", required=True, help="Audit directory that holds database/file_audit.sqlite")
    export = sub.add_parser(
        "export",
        help="Copy the files worth keeping to a folder or a verified 7-Zip archive.",
        description=(
            "Copy the chosen files out of the scanned source into a folder, or pack them into a new 7z archive "
            "that is tested and compared with the audit. The source is only read. --to must not be inside it. "
            "--select has no default: say which files you want. Exit code 0 when nothing failed, "
            "1 when some files failed, 2 when the export was refused, 130 after Ctrl+C."
        ),
        epilog=_examples(
            "DataKeepr export --out E:\\audit --to F:\\rescue --select list1",
            "DataKeepr export --out E:\\audit --to F:\\rescue --select keep --format 7z",
            "DataKeepr export --out E:\\audit --to F:\\rescue --select list1 --format 7z --volume-size 4g",
        ),
        formatter_class=_FORMAT,
    )
    export.add_argument("--out", required=True, help="Audit directory that holds database/file_audit.sqlite")
    export.add_argument("--to", required=True, help="Destination folder, on another disk than the source")
    export.add_argument(
        "--select",
        required=True,
        choices=("list1", "keep"),
        help='list1: List 1 without the files marked "not needed", plus the files marked keep. keep: the KEEP verdict plus keep marks.',
    )
    export.add_argument("--format", choices=("folder", "7z"), default="folder", help="folder (default) or one 7z archive")
    export.add_argument("--compression", choices=("fast", "normal", "store"), default="fast", help="7z only (default fast)")
    export.add_argument("--volume-size", default=None, help="7z only: split into volumes, for example 4g")
    help_cmd = sub.add_parser(
        "help",
        help="Show this help, or help for one command.",
        description="With no topic, list the commands and a few examples. With a topic, show that command.",
        epilog=_examples(
            "DataKeepr help",
            "DataKeepr help scan",
        ),
        formatter_class=_FORMAT,
    )
    help_cmd.add_argument(
        "topic",
        nargs="?",
        choices=("scan", "list-models", "ui", "benchmark", "report", "export", "help"),
        help="Command to describe. Omit it to list every command.",
    )
    commands = {"scan": scan, "list-models": models, "ui": ui, "benchmark": bench, "report": report, "export": export, "help": help_cmd}
    args = parser.parse_args(argv)
    if args.command == "help":
        (commands[args.topic] if args.topic else parser).print_help()
        return 0
    if args.command == "benchmark":
        return _benchmark(args)
    if args.command == "list-models":
        return _list_models(args)
    if args.command == "report":
        return _report(args)
    if args.command == "export":
        return _export(args)
    if args.command == "ui":
        try:
            serve_ui(args.out, args.port, preset=_form_preset(args), api_key=args.api_key)
        except OSError as exc:
            print(exc, file=sys.stderr)
            return 2
        return 0
    try:
        config = config_from_rules(
            base_url=args.base_url,
            api_key=resolve_api_key(args.api_key),
            model_pass1=_model_override(args.model),
            model_pass2=_model_override(args.model_pass2),
            batch_size=args.batch_size,
            timeout=args.timeout,
            temperature=args.temperature,
            temperature_pass2=args.temperature_pass2,
            parallel_requests=args.parallel_requests,
            folder_provider=args.folder_provider,
            model_jev=_model_override(args.jev_model),
        )
        summary = run_scan(
            args.source,
            args.out,
            resume=not args.no_resume,
            sha256_mode=args.sha256,
            enable_ai=not args.no_ai,
            ai_config=config,
            mode="fast" if args.fast else "full",
            io_workers=args.io_workers,
            log=ConsoleLog(sys.stderr),
        )
    except KeyboardInterrupt:
        print("scan interrupted; run the same command again to resume", file=sys.stderr)
        return 130
    except LLMUnreachable as exc:
        print(f"AI endpoint error: {exc}", file=sys.stderr)
        return 1
    except (OutputInsideSource, ScanSourceError, ScanDatabaseError) as exc:
        print(exc, file=sys.stderr)
        return 2
    print(f"{summary.files} files, {summary.directories} directories, {summary.errors} errors")
    print(f"database: {summary.database}")
    return 0


def _benchmark(args) -> int:
    if args.source and args.files is not None:
        print("--files applies only when no --source is given", file=sys.stderr)
        return 2
    count = 200 if args.files is None else args.files
    if count < 1:
        print("--files must be at least 1", file=sys.stderr)
        return 2
    try:
        result = run_benchmark(
            args.out,
            source=args.source,
            files=count,
            mode="full" if args.full else "fast",
        )
    except (OutputInsideSource, ScanSourceError, ScanDatabaseError) as exc:
        print(exc, file=sys.stderr)
        return 2
    print(format_benchmark(result))
    return 0


def _report(args) -> int:
    if not (Path(args.out) / "database" / "file_audit.sqlite").is_file():
        print(f"no scan database under {args.out}", file=sys.stderr)
        return 2
    rebuild_reports(args.out)
    print(f"reports rewritten under {args.out}")
    return 0


def _export(args) -> int:
    job = ExportJob()
    settings = ExportSettings(
        select=args.select,
        format=args.format,
        destination=args.to,
        level=args.compression,
        volume_size=args.volume_size,
    )
    try:
        job.start(args.out, settings)
    except (ExportRequestError, ValueError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 2
    last = 0.0
    try:
        while job.wait(timeout=0.2)["state"] in ("running", "stopping"):
            if time.monotonic() - last >= 2:
                last = time.monotonic()
                status = job.status()
                print(
                    f"export: {status['files_done']:,}/{status['files_total']:,} files, "
                    f"{status['bytes_done'] / 1e9:.1f}/{status['bytes_total'] / 1e9:.1f} GB",
                    flush=True,
                )
    except KeyboardInterrupt:
        job.stop()
        job.wait()
        print("export stopped", file=sys.stderr)
        return 130
    status = job.status()
    if status["state"] == "failed":
        print(f"export failed: {status['error']}", file=sys.stderr)
        return 1
    for failure in status["failures"]:
        print(f"{failure['rel_path']}: {failure['error']}", file=sys.stderr)
    if args.format == "7z":
        print(f"archived {status['copied']}, changed {status['changed']}, failed {status['failed']}: {status['archive']}")
    else:
        print(f"copied {status['copied']}, skipped {status['skipped']}, failed {status['failed']}")
    return 1 if status["failed"] or status["changed"] else 0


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
