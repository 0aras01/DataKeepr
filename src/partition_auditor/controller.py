"""Scan controller (FINAL_PLAN.md §4.1 module 1).

Validates that the output directory is outside the source, stores progress in
SQLite on that output directory, and can resume a scan that stopped early.
"""

from __future__ import annotations

import json
import os
import signal
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .classifier import ClassifierConfig, UrllibChatClient, classify_records
from .content import enrich_content
from .db import Database
from .engine import DecisionContext, decide_all, load_rules
from .installation import write_installation
from .inventory import write_inventory
from .manual_review import apply_manual_review, is_manual_review
from .models import FileRecord
from .ntfs import PosixMetadataCollector, WindowsMetadataCollector
from .report import write_decision_reports
from .safety import assert_output_outside_source
from .scanner import iter_records
from .walk_policy import WalkPolicy, default_walk_policy

Collector = PosixMetadataCollector | WindowsMetadataCollector

# One transaction per batch instead of per file (walk / decide / review).
_UPSERT_BATCH = 500
_VALID_MODES = frozenset({"full", "fast"})


class ScanDatabaseError(ValueError):
    """The output database belongs to a different source."""


@dataclass(frozen=True)
class ScanSummary:
    source: str
    output: str
    files: int
    directories: int
    errors: int
    database: str
    csv_path: str
    markdown_path: str


def run_scan(
    source: Path | str,
    output: Path | str,
    *,
    resume: bool = True,
    sha256_mode: str = "lists",
    collector: Collector | None = None,
    open_binary=None,
    enable_ai: bool = False,
    ai_config: ClassifierConfig | None = None,
    ai_client=None,
    on_record: Callable[[FileRecord], None] | None = None,
    mode: str = "full",
    walk_policy: WalkPolicy | None = None,
) -> ScanSummary:
    """Inventory `source` and write the database and reports under `output` only.

    `mode=full` runs content extraction and rich reports; walk opens content only
    where the walk policy says so (bulk dirs / binaries stay metadata-only).
    `mode=fast` is inventory + rules only: no file-byte opens, no extractors,
    no thumbnails, compact List 1.
    """
    if sha256_mode not in {"all", "lists"}:
        raise ValueError("sha256_mode must be 'all' or 'lists'")
    if mode not in _VALID_MODES:
        raise ValueError("mode must be 'full' or 'fast'")
    policy = walk_policy or default_walk_policy()
    assert_output_outside_source(source, output)
    source_abs = os.path.abspath(source)
    source_real = str(Path(source).resolve())
    output_path = Path(output)
    output_path.mkdir(parents=True, exist_ok=True)
    database_path = output_path / "database" / "file_audit.sqlite"
    timings: dict[str, float] = {}

    db = Database(database_path)
    try:
        db.open()
    except sqlite3.DatabaseError as exc:
        raise ScanDatabaseError(
            f"output database cannot be opened ({exc}). It may be corrupt, locked, or the output disk may be full."
        ) from exc
    previous_term = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, _raise_keyboard_interrupt)
    try:
        try:
            existing = db.get_meta("source_real")
            if existing and existing != source_real:
                raise ScanDatabaseError(f"database belongs to {existing}, not {source_real}")
            db.set_meta("source_root", source_abs)
            db.set_meta("source_real", source_real)
            db.set_meta("output_root", str(output_path.resolve()))
            db.set_meta("program_version", __version__)
            db.set_meta("sha256_mode", sha256_mode)
            db.set_meta("scan_mode", mode)
            db.set_meta("scan_status", "running")
            if db.get_meta("scan_started") is None:
                db.set_meta("scan_started", _now())
            skip = _resume_skip(db, resume=resume, mode=mode, sha256_mode=sha256_mode)

            t0 = time.perf_counter()
            deferred = _walk_into_db(
                db,
                source_abs,
                collector=collector,
                sha256=(sha256_mode == "all"),
                skip_paths=skip,
                open_binary=open_binary,
                read_content=(mode != "fast"),
                policy=policy,
                on_record=on_record,
                force_content=(sha256_mode == "all"),
            )
            timings["walk"] = time.perf_counter() - t0
            db.set_meta("content_deferred_files", str(deferred))

            if mode == "full":
                t0 = time.perf_counter()
                enrich_content(db, output_path, opener=open_binary)
                timings["enrich"] = time.perf_counter() - t0
            else:
                timings["enrich"] = 0.0

            t0 = time.perf_counter()
            write_installation(db, output_path)
            timings["installation"] = time.perf_counter() - t0

            t0 = time.perf_counter()
            _apply_manual_review(db)
            if enable_ai and mode == "full":
                config = ai_config or ClassifierConfig()
                classify_records(db, config, ai_client or UrllibChatClient(config), output=output_path)
                _apply_manual_review(db)
            timings["classify"] = time.perf_counter() - t0

            t0 = time.perf_counter()
            records = list(db.iter_files())
            locations = [row["install_location"] for row in db.list_installed_apps() if row["install_location"]]
            decide_all(records, DecisionContext(rules=load_rules(), install_locations=locations))
            _upsert_batches(db, [rec for rec in records if not rec.is_dir])
            timings["decide"] = time.perf_counter() - t0

            t0 = time.perf_counter()
            write_decision_reports(
                records,
                output_path,
                source=source_abs,
                rules_note="rules/*.yaml",
                compact=(mode == "fast"),
            )
            csv_path, md_path, log_path = write_inventory(db, output_path, source=source_abs, status="complete")
            timings["report"] = time.perf_counter() - t0

            rounded = {k: round(v, 4) for k, v in timings.items()}
            db.set_meta("phase_timings_json", json.dumps(rounded))
            _append_timing_log(log_path, timings, mode=mode)
            _merge_summary_timings(output_path / "summary.json", mode=mode, timings=rounded)

            db.set_meta("scan_status", "complete")
            db.set_meta("scan_finished", _now())
            files = db.count("is_dir = 0")
            directories = db.count("is_dir = 1")
            errors = db.count("scan_error IS NOT NULL")
        except KeyboardInterrupt:
            _mark_interrupted(db, output_path, source_abs)
            raise
        except sqlite3.OperationalError as exc:
            _mark_interrupted(db, output_path, source_abs)
            message = str(exc).casefold()
            if "full" in message or "disk" in message:
                raise ScanDatabaseError(f"output disk is full: {exc}") from exc
            if "locked" in message or "busy" in message:
                raise ScanDatabaseError(f"output database is locked: {exc}") from exc
            raise ScanDatabaseError(f"output database write failed: {exc}") from exc
        except Exception:
            _mark_interrupted(db, output_path, source_abs)
            raise
    finally:
        signal.signal(signal.SIGTERM, previous_term)
        db.close()

    return ScanSummary(
        source=source_abs,
        output=str(output_path),
        files=files,
        directories=directories,
        errors=errors,
        database=str(database_path),
        csv_path=str(csv_path),
        markdown_path=str(md_path),
    )


def _raise_keyboard_interrupt(signum, frame) -> None:
    """Turn SIGTERM (kill) into Ctrl+C so the scan can record that it stopped."""
    raise KeyboardInterrupt


def _resume_skip(db: Database, *, resume: bool, mode: str, sha256_mode: str) -> set[str]:
    """Paths a resumed scan may leave unread.

    A file stored by `--fast` has no header, hash or type. A later `full` scan,
    or one that asks for SHA-256 of every file, must open it again. A file the
    walk deferred is complete only when its guessed type is enough: `full` with
    `sha256_mode=all` still needs the digest.
    """
    if not resume:
        return set()
    skip: set[str] = set()
    for rec in db.iter_files():
        if rec.is_dir:
            skip.add(rec.path)
            continue
        deferred = bool((rec.evidence or {}).get("content_deferred"))
        unread = rec.quick_hash is None and not deferred
        needs_digest = sha256_mode == "all" and not rec.sha256
        if mode == "full" and (unread or needs_digest):
            continue
        skip.add(rec.path)
    return skip


def _mark_interrupted(db: Database, output: Path, source: str) -> None:
    db.rollback_open_transaction()
    try:
        db.set_meta("scan_status", "interrupted")
        write_inventory(db, output, source=source, status="interrupted")
    except (sqlite3.Error, OSError):
        return


def _walk_into_db(
    db: Database,
    source_abs: str,
    *,
    collector: Collector | None,
    sha256: bool,
    skip_paths: set[str],
    open_binary,
    read_content: bool,
    policy: WalkPolicy,
    on_record: Callable[[FileRecord], None] | None = None,
    force_content: bool = False,
) -> int:
    """Return how many non-dir files deferred content opens."""
    batch: list[FileRecord] = []
    deferred = 0
    for rec in iter_records(
        source_abs,
        collector=collector,
        sha256=sha256,
        skip_paths=skip_paths,
        open_binary=open_binary,
        read_content=read_content,
        policy=policy,
        force_content=force_content,
    ):
        if on_record is not None:
            on_record(rec)
        if not rec.is_dir and rec.evidence.get("content_deferred"):
            deferred += 1
        batch.append(rec)
        if len(batch) >= _UPSERT_BATCH:
            db.upsert_files(batch)
            batch.clear()
    if batch:
        db.upsert_files(batch)
    return deferred


def _upsert_batches(db: Database, records: list[FileRecord]) -> None:
    for start in range(0, len(records), _UPSERT_BATCH):
        db.upsert_files(records[start : start + _UPSERT_BATCH])


def _apply_manual_review(db: Database) -> None:
    batch: list[FileRecord] = []
    for rec in list(db.iter_files()):
        if rec.is_dir or not is_manual_review(rec.ext, rec.magic_type):
            continue
        apply_manual_review(rec)
        batch.append(rec)
        if len(batch) >= _UPSERT_BATCH:
            db.upsert_files(batch)
            batch.clear()
    if batch:
        db.upsert_files(batch)


def _append_timing_log(log_path: Path, timings: dict[str, float], *, mode: str) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    parts = [f"mode={mode}"] + [f"phase={name} {seconds:.3f}s" for name, seconds in timings.items()]
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(" ".join(parts) + "\n")


def _merge_summary_timings(path: Path, *, mode: str, timings: dict[str, float]) -> None:
    if not path.is_file():
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    if not isinstance(data, dict):
        return
    data["scan_mode"] = mode
    data["phase_timings"] = timings
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _now() -> str:
    return datetime.now(UTC).isoformat()
