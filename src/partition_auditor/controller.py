"""Scan controller (FINAL_PLAN.md §4.1 module 1).

Validates that the output directory is outside the source, stores progress in
SQLite on that output directory, and can resume a scan that stopped early.
"""

from __future__ import annotations

import os
import signal
import sqlite3
import threading
import time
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


class ScanControl:
    """Cooperative pause and stop, checked between committed records and phases.

    Stop raises KeyboardInterrupt so the scan records the same interrupted,
    resumable state as Ctrl+C. Pause blocks the worker until continue or stop.
    The control object only touches memory. It never writes to the source.
    """

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._pause = False
        self._stop = False
        self._blocked = False
        self._finished = False
        self.phase: str | None = None
        self.phases: list[str] = []
        self.files_processed = 0
        self.errors = 0
        self.error_samples: list[dict[str, str]] = []
        self.current_path: str | None = None

    def prime(self, *, files: int, errors: int) -> None:
        with self._cond:
            self.files_processed = files
            self.errors = errors

    def pause_requested(self) -> bool:
        with self._cond:
            return self._pause

    def stop_requested(self) -> bool:
        with self._cond:
            return self._stop

    def request_pause(self) -> bool:
        with self._cond:
            if self._finished or self._stop:
                return False
            self._pause = True
            self._cond.notify_all()
            return True

    def request_continue(self) -> bool:
        with self._cond:
            if not self._pause:
                return False
            self._pause = False
            self._blocked = False
            self._cond.notify_all()
            return True

    def request_stop(self) -> bool:
        with self._cond:
            if self._finished:
                return False
            self._stop = True
            self._pause = False
            self._cond.notify_all()
            return True

    def wait_until_blocked(self, timeout: float | None = None) -> bool:
        with self._cond:
            deadline = None if timeout is None else time.monotonic() + timeout
            while not self._blocked and not self._finished and not self._stop:
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    return False
                self._cond.wait(remaining)
            return self._blocked

    def finish(self) -> None:
        with self._cond:
            self._finished = True
            self._blocked = False
            self._cond.notify_all()

    def checkpoint(self, phase: str, record=None, *, count_error: bool = True) -> None:
        """Record progress, then pause or stop at this safe point."""
        with self._cond:
            if phase != self.phase:
                self.phase = phase
                self.phases.append(phase)
            if record is not None:
                self.current_path = record.path
                if not record.is_dir:
                    self.files_processed += 1
                if count_error and record.scan_error:
                    self.errors += 1
                    if len(self.error_samples) < 20:
                        self.error_samples.append({"path": record.path, "error": record.scan_error})
            while self._pause and not self._stop:
                self._blocked = True
                self._cond.notify_all()
                self._cond.wait()
            self._blocked = False
            if self._stop:
                self._cond.notify_all()
                raise KeyboardInterrupt

    def snapshot(self) -> dict:
        with self._cond:
            return {
                "phase": self.phase,
                "phases": list(self.phases),
                "files_processed": self.files_processed,
                "errors": self.errors,
                "error_samples": [dict(item) for item in self.error_samples],
                "current_path": self.current_path,
                "blocked": self._blocked,
                "pause_requested": self._pause,
                "stop_requested": self._stop,
            }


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
    control: ScanControl | None = None,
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
    previous_term = _capture_term_handler()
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
            if control is not None:
                if resume:
                    control.prime(files=db.count("is_dir = 0"), errors=db.count("scan_error IS NOT NULL"))
                else:
                    control.prime(files=0, errors=0)
                control.checkpoint("inventory")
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
                if control is not None:
                    control.checkpoint("inventory", rec, count_error=rec.path not in skip)
            _checkpoint(control, "content")
            enrich_content(
                db,
                output_path,
                on_item=None if control is None else (lambda _rec: control.checkpoint("content")),
            )
            _checkpoint(control, "installation")
            write_installation(db, output_path)
            _checkpoint(control, "manual_review")
            _apply_manual_review(db)
            if enable_ai:
                _checkpoint(control, "classification")
                config = ai_config or ClassifierConfig()
                classify_records(
                    db,
                    config,
                    ai_client or UrllibChatClient(config),
                    output=output_path,
                    on_progress=None if control is None else (lambda: control.checkpoint("classification")),
                )
                _checkpoint(control, "manual_review")
                _apply_manual_review(db)
            _checkpoint(control, "decisions")
            records = list(db.iter_files())
            locations = [row["install_location"] for row in db.list_installed_apps() if row["install_location"]]
            decide_all(records, DecisionContext(rules=load_rules(), install_locations=locations))
            for rec in records:
                if not rec.is_dir:
                    db.upsert_file(rec)
            _checkpoint(control, "reports")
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
        if previous_term is not _NO_SIGNAL:
            signal.signal(signal.SIGTERM, previous_term)
        db.close()
        if control is not None:
            control.finish()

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


_NO_SIGNAL = object()


def _capture_term_handler():
    """Install the SIGTERM handler on the main thread only.

    signal.signal cannot be called from the UI worker that runs a scan. A scan
    started from the browser stops through ScanControl instead. The CLI scan
    still runs on the main thread and keeps the Ctrl+C / SIGTERM behaviour.
    """
    if threading.current_thread() is not threading.main_thread():
        return _NO_SIGNAL
    previous = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, _raise_keyboard_interrupt)
    return previous


def _checkpoint(control: ScanControl | None, phase: str) -> None:
    if control is not None:
        control.checkpoint(phase)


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
