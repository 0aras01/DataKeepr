"""Scan controller (FINAL_PLAN.md §4.1 module 1).

Validates that the output directory is outside the source, stores progress in
SQLite on that output directory, and can resume a scan that stopped early.
"""

from __future__ import annotations

import os
import signal
import sqlite3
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
from .ntfs import PosixMetadataCollector, WindowsMetadataCollector
from .report import write_decision_reports
from .safety import assert_output_outside_source
from .scanner import iter_records

Collector = PosixMetadataCollector | WindowsMetadataCollector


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
    on_record=None,
) -> ScanSummary:
    """Inventory `source` and write the database and reports under `output` only."""
    if sha256_mode not in {"all", "lists"}:
        raise ValueError("sha256_mode must be 'all' or 'lists'")
    assert_output_outside_source(source, output)
    source_abs = os.path.abspath(source)
    source_real = str(Path(source).resolve())
    output_path = Path(output)
    output_path.mkdir(parents=True, exist_ok=True)
    database_path = output_path / "database" / "file_audit.sqlite"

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
            db.set_meta("scan_status", "running")
            if db.get_meta("scan_started") is None:
                db.set_meta("scan_started", _now())
            skip = {rec.path for rec in db.iter_files()} if resume else set()
            for rec in iter_records(
                source_abs,
                collector=collector,
                sha256=(sha256_mode == "all"),
                skip_paths=skip,
                open_binary=open_binary,
            ):
                if on_record is not None:
                    on_record(rec)
                db.upsert_file(rec)
            enrich_content(db, output_path)
            write_installation(db, output_path)
            _apply_manual_review(db)
            if enable_ai:
                config = ai_config or ClassifierConfig()
                classify_records(db, config, ai_client or UrllibChatClient(config), output=output_path)
                _apply_manual_review(db)
            records = list(db.iter_files())
            locations = [row["install_location"] for row in db.list_installed_apps() if row["install_location"]]
            decide_all(records, DecisionContext(rules=load_rules(), install_locations=locations))
            for rec in records:
                if not rec.is_dir:
                    db.upsert_file(rec)
            write_decision_reports(records, output_path, source=source_abs, rules_note="rules/*.yaml")
            csv_path, md_path, _log_path = write_inventory(db, output_path, source=source_abs, status="complete")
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


def _mark_interrupted(db: Database, output: Path, source: str) -> None:
    db.rollback_open_transaction()
    try:
        db.set_meta("scan_status", "interrupted")
        write_inventory(db, output, source=source, status="interrupted")
    except (sqlite3.Error, OSError):
        return


def _apply_manual_review(db: Database) -> None:
    for rec in list(db.iter_files()):
        if rec.is_dir or not is_manual_review(rec.ext, rec.magic_type):
            continue
        apply_manual_review(rec)
        db.upsert_file(rec)


def _now() -> str:
    return datetime.now(UTC).isoformat()
