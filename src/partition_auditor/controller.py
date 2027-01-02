"""Scan controller (FINAL_PLAN.md §4.1 module 1).

Validates that the output directory is outside the source, stores progress in
SQLite on that output directory, and can resume a scan that stopped early.
"""

from __future__ import annotations

import json
import os
import signal
import sqlite3
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .classifier import (
    ClassifierConfig,
    MeasuredClient,
    RequestStats,
    UrllibChatClient,
    check_endpoint,
    classify_records,
)
from .content import enrich_content
from .db import Database
from .engine import DecisionContext, decide_all, decided_without_model, load_rules
from .folders import run_folder_pass
from .installation import write_installation
from .inventory import write_inventory, write_inventory_status
from .jev import JevFolderClient, check_jev
from .manual_review import apply_manual_review, is_manual_review
from .models import FileRecord
from .ntfs import PosixMetadataCollector, WindowsMetadataCollector
from .report import write_decision_reports
from .safety import assert_output_outside_source
from .scanner import count_files, iter_records
from .walk_policy import WalkPolicy, default_walk_policy

Collector = PosixMetadataCollector | WindowsMetadataCollector

# One transaction per batch instead of per file (walk / decide / review).
_UPSERT_BATCH = 500
_DEFAULT_IO_WORKERS = 4
_VALID_MODES = frozenset({"full", "fast"})


class ScanDatabaseError(ValueError):
    """The output database belongs to a different source."""


class ConsoleLog:
    """Progress lines for a long scan. Writes only to the given stream."""

    def __init__(self, stream, *, interval: float = 2.0) -> None:
        self._stream = stream
        self._interval = interval
        self._lock = threading.Lock()
        self._phase: str | None = None
        self._phase_started = time.monotonic()
        self._last = self._phase_started
        self._total: int | None = None

    def line(self, text: str) -> None:
        with self._lock:
            print(text, file=self._stream, flush=True)

    def start(self, *, source: str, output: str, mode: str) -> None:
        self.line(f"scan start source={source} output={output} mode={mode}")

    def phase(self, name: str, *, total: int | None = None) -> None:
        with self._lock:
            self._phase = name
            self._phase_started = time.monotonic()
            self._last = self._phase_started
            self._total = total
            suffix = f" files={total}" if total is not None else ""
            print(f"phase {name}{suffix}", file=self._stream, flush=True)

    def total(self, files: int) -> None:
        """Print the counted size of the source before the walk starts."""
        self.line(f"source files={files}")

    def tick(
        self,
        *,
        files: int,
        errors: int,
        path: str | None = None,
        total: int | None = None,
        base: int = 0,
    ) -> None:
        """`base` is how many of `files` were already done before this run (resume);
        they count toward the bar but not toward the rate and the ETA."""
        now = time.monotonic()
        with self._lock:
            if now - self._last < self._interval:
                return
            self._last = now
            if total is not None:
                self._total = total
            elapsed = max(now - self._phase_started, 1e-9)
            rate = max(files - base, 0) / elapsed
            eta = _eta(files, self._total, rate)
            where = f"  {_short_path(path)}" if path else ""
            phase = self._phase or "scan"
            bar = _progress_bar(files, self._total)
            counted = f"{files}/{self._total}" if self._total else str(files)
            print(
                f"{phase}  {bar}{counted} files  {errors} errors  {rate:.1f}/s  {elapsed:.0f}s{eta}{where}",
                file=self._stream,
                flush=True,
            )

    def complete(self, *, files: int, directories: int, errors: int, timings: dict[str, float]) -> None:
        parts = " ".join(f"{name}={seconds:.1f}s" for name, seconds in timings.items())
        self.line(f"scan complete files={files} directories={directories} errors={errors} {parts}".rstrip())

    def stopped(self) -> None:
        self.line("scan stopped")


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
        self.files_total: int | None = None
        self.phase_done = 0
        self.phase_total: int | None = None
        self.errors = 0
        self.error_samples: list[dict[str, str]] = []
        self.current_path: str | None = None

    def prime(self, *, files: int, errors: int) -> None:
        with self._cond:
            self.files_processed = files
            self.errors = errors

    def set_total(self, files_total: int | None) -> None:
        """Size of the source as counted before the walk."""
        with self._cond:
            self.files_total = files_total

    def set_phase_progress(self, done: int, total: int | None, *, current: str | None = None) -> None:
        """Units finished and expected within the current phase (content, classification).

        `current` replaces the shown path; None leaves it as it is.
        """
        with self._cond:
            self.phase_done = done
            self.phase_total = total
            if current is not None:
                self.current_path = current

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
                self.phase_done = 0
                self.phase_total = None
                self.current_path = None  # phases that report counts only must not show the last file
            if record is not None:
                self._note_locked(record, count_error=count_error)
            self._wait_locked()

    def note_record(self, record, *, count_error: bool = True) -> None:
        """Count a record before its batch is committed. Does not pause or stop."""
        with self._cond:
            self._note_locked(record, count_error=count_error)

    def _note_locked(self, record, *, count_error: bool) -> None:
        self.current_path = record.path
        if not record.is_dir:
            self.files_processed += 1
        if count_error and record.scan_error:
            self.errors += 1
            if len(self.error_samples) < 20:
                self.error_samples.append({"path": record.path, "error": record.scan_error})

    def _wait_locked(self) -> None:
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
            if self.phase == "inventory":
                # The walk counts files as it goes; the total came from count_files().
                phase_done = self.files_processed
                phase_total = self.files_total
            else:
                phase_done = self.phase_done
                phase_total = self.phase_total
            return {
                "phase": self.phase,
                "phases": list(self.phases),
                "files_processed": self.files_processed,
                "files_total": self.files_total,
                "phase_done": phase_done,
                "phase_total": phase_total,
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
    jev_client=None,
    on_record: Callable[[FileRecord], None] | None = None,
    control: ScanControl | None = None,
    mode: str = "full",
    walk_policy: WalkPolicy | None = None,
    io_workers: int | None = None,
    log: ConsoleLog | None = None,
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
    config = ai_config or ClassifierConfig()
    stats = RequestStats()
    client = MeasuredClient(ai_client or UrllibChatClient(config), stats)
    # folder_provider="jev": the folder pass goes to the TypeSafe Jev API; the file passes keep the
    # chat endpoint. An injected ai_client without a jev_client still answers every phase itself.
    folder_client = client
    if enable_ai and mode == "full" and config.folder_provider == "jev" and (jev_client is not None or ai_client is None):
        folder_client = MeasuredClient(
            jev_client or JevFolderClient(config, api_key=config.jev_api_key), stats
        )
    if enable_ai and mode == "full" and ai_client is None:
        stats.phase = "check"
        # Fail fast: an unreachable model stops the scan before anything is written.
        check_endpoint(config, client=client)
        if folder_client is not client:
            check_jev(config, folder_client)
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
            db.set_meta("scan_mode", mode)
            db.set_meta("scan_status", "running")
            if db.get_meta("scan_started") is None:
                db.set_meta("scan_started", _now())
            skip = _resume_skip(db, resume=resume, mode=mode, sha256_mode=sha256_mode)
            # Stored files the walk will not yield again. Every stored directory is in
            # `skip`; stored files left out of it (unread after --fast, digest missing,
            # scan errors) are walked again and must not be counted twice.
            baseline = len(skip) - db.count("is_dir = 1") if resume else 0
            if control is not None:
                if resume:
                    control.prime(files=baseline, errors=db.count("scan_error IS NOT NULL"))
                else:
                    control.prime(files=0, errors=0)
            if log is not None:
                log.start(source=source_abs, output=str(output_path), mode=mode)

            if io_workers is None:
                effective_workers = 1 if open_binary is not None else _DEFAULT_IO_WORKERS
            else:
                effective_workers = max(1, int(io_workers))

            _log_phase(log, "count")
            t0 = time.perf_counter()
            _checkpoint(control, "counting")
            files_total = count_files(
                source_abs,
                policy=policy,
                # Pause/Stop must work during a long count, not only once the walk starts.
                on_directory=None if control is None else (lambda: control.checkpoint("counting")),
            )
            db.set_meta("files_total", str(files_total))
            if control is not None:
                control.set_total(files_total)
            if log is not None:
                log.total(files_total)
            timings["count"] = time.perf_counter() - t0

            _log_phase(log, "walk", total=files_total)
            t0 = time.perf_counter()
            _checkpoint(control, "inventory")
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
                control=control,
                io_workers=effective_workers,
                log=log,
                files_baseline=baseline,
            )
            timings["walk"] = time.perf_counter() - t0
            db.set_meta("content_deferred_files", str(deferred))

            if mode == "full":
                file_total = db.count("is_dir = 0")
                _log_phase(log, "enrich", total=file_total)
                t0 = time.perf_counter()
                _checkpoint(control, "content")
                enrich_content(
                    db,
                    output_path,
                    opener=open_binary,
                    on_item=None if control is None else (lambda _rec: control.checkpoint("content")),
                    on_progress=None if control is None and log is None else _enrich_progress(control, log, file_total),
                )
                timings["enrich"] = time.perf_counter() - t0
            else:
                timings["enrich"] = 0.0

            _log_phase(log, "installation")
            t0 = time.perf_counter()
            _checkpoint(control, "installation")
            write_installation(db, output_path)
            locations = [row["install_location"] for row in db.list_installed_apps() if row["install_location"]]
            timings["installation"] = time.perf_counter() - t0

            skip: set[str] = set()
            if enable_ai and mode == "full":
                # FINAL_PLAN §2: files the engine decides by rule never reach the model.
                skip = decided_without_model(
                    list(db.iter_files()), DecisionContext(rules=load_rules(), install_locations=locations)
                )
                _log_phase(log, "folders")
                stats.phase = "folders"
                t0 = time.perf_counter()
                _checkpoint(control, "folders")
                with_role, judged = run_folder_pass(
                    db,
                    config,
                    folder_client,
                    skip_paths=skip,
                    on_progress=(
                        None if control is None and log is None else _classify_progress(control, log, "folders")
                    ),
                )
                db.set_meta("folders_judged", str(judged))
                db.set_meta("folders_with_role", str(with_role))
                timings["folders"] = time.perf_counter() - t0

            _log_phase(log, "classify")
            stats.phase = "classify"
            t0 = time.perf_counter()
            _checkpoint(control, "manual_review")
            _apply_manual_review(db)
            if enable_ai and mode == "full":
                _checkpoint(control, "classification")
                classify_records(
                    db,
                    config,
                    client,
                    output=output_path,
                    on_progress=None if control is None and log is None else _classify_progress(control, log),
                    skip_paths=skip,
                )
                _checkpoint(control, "manual_review")
                _apply_manual_review(db)
            timings["classify"] = time.perf_counter() - t0

            _log_phase(log, "decide")
            t0 = time.perf_counter()
            _checkpoint(control, "decisions")
            records = list(db.iter_files())
            decide_all(records, DecisionContext(rules=load_rules(), install_locations=locations))
            _upsert_batches(db, [rec for rec in records if not rec.is_dir])
            timings["decide"] = time.perf_counter() - t0

            _log_phase(log, "report")
            t0 = time.perf_counter()
            _checkpoint(control, "reports")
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
            model_requests = stats.public() if enable_ai and mode == "full" else None
            _append_timing_log(log_path, timings, mode=mode, model_requests=model_requests)
            _merge_summary_timings(output_path / "summary.json", mode=mode, timings=rounded, model_requests=model_requests)

            db.set_meta("scan_status", "complete")
            db.set_meta("scan_finished", _now())
            files = db.count("is_dir = 0")
            directories = db.count("is_dir = 1")
            errors = db.count("scan_error IS NOT NULL")
            if log is not None:
                log.complete(files=files, directories=directories, errors=errors, timings=rounded)
        except KeyboardInterrupt:
            if log is not None:
                log.stopped()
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


def _enrich_progress(control: ScanControl | None, log: ConsoleLog | None, total: int):
    """Per-record counter for the content phase, without committing per file."""
    seen = 0
    errors = 0

    def progress(rec) -> None:
        nonlocal seen, errors
        if rec.is_dir:
            return
        seen += 1
        if rec.scan_error:
            errors += 1
        if control is not None:
            control.set_phase_progress(seen, total)
        if log is not None:
            log.tick(files=seen, errors=errors, path=rec.path)

    return progress


def _classify_progress(control: ScanControl | None, log: ConsoleLog | None, phase: str = "classification"):
    """Model batches report `(done, total)` for the pass that is running, and the batch being sent."""

    def progress(done: int, total: int, current: str | None = None) -> None:
        if control is not None:
            control.checkpoint(phase)
            control.set_phase_progress(done, total, current=current)
        if log is not None:
            log.tick(files=done, errors=0, total=total)

    return progress


def _log_phase(log: ConsoleLog | None, name: str, *, total: int | None = None) -> None:
    if log is not None:
        log.phase(name, total=total)


def _progress_bar(done: int, total: int | None, width: int = 20) -> str:
    """ASCII bar for the console. Empty when the total is unknown."""
    if not total or total <= 0:
        return ""
    fraction = min(1.0, max(0.0, done / total))
    filled = round(fraction * width)
    percent = round(fraction * 100)
    return f"[{'#' * filled}{'-' * (width - filled)}] {percent:3d}%  "


def _eta(files: int, total: int | None, rate: float) -> str:
    if not total or rate <= 0 or files >= total:
        return ""
    return f"  eta {_format_seconds((total - files) / rate)}"


def _format_seconds(seconds: float) -> str:
    whole = max(0, int(seconds + 0.5))
    minutes, secs = divmod(whole, 60)
    if minutes >= 60:
        hours, minutes = divmod(minutes, 60)
        return f"{hours}h{minutes:02d}m"
    if minutes:
        return f"{minutes}m{secs:02d}s"
    return f"{secs}s"


def _short_path(path: str) -> str:
    if len(path) <= 80:
        return path
    return "…" + path[-79:]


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
    """Record the interrupt; a further Ctrl+C must not abort this bookkeeping."""
    while True:
        try:
            db.rollback_open_transaction()
            db.set_meta("scan_status", "interrupted")
            write_inventory_status(db, output, source=source, status="interrupted")
            return
        except KeyboardInterrupt:
            continue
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
    control: ScanControl | None = None,
    io_workers: int = 1,
    log: ConsoleLog | None = None,
    files_baseline: int = 0,
) -> int:
    """Return how many non-dir files deferred content opens.

    Records are committed in batches. A pause or stop flushes the open batch
    first, so the hold starts after the current file is in the output database.
    """
    batch: list[FileRecord] = []
    deferred = 0
    seen_files = 0
    seen_errors = 0

    def flush() -> None:
        nonlocal batch
        if not batch:
            return
        db.upsert_files(batch)
        batch = []
        if control is not None:
            control.checkpoint("inventory")

    for rec in iter_records(
        source_abs,
        collector=collector,
        sha256=sha256,
        skip_paths=skip_paths,
        open_binary=open_binary,
        read_content=read_content,
        policy=policy,
        force_content=force_content,
        io_workers=io_workers,
    ):
        if on_record is not None:
            try:
                on_record(rec)
            except KeyboardInterrupt:
                # The record that raised is not part of the batch. Commit the
                # files already accepted so Ctrl+C stays resumable.
                flush()
                raise
        if not rec.is_dir and rec.evidence.get("content_deferred"):
            deferred += 1
        batch.append(rec)
        if not rec.is_dir:
            seen_files += 1
            if rec.scan_error and rec.path not in skip_paths:
                seen_errors += 1
            if log is not None:
                log.tick(files=files_baseline + seen_files, errors=seen_errors, path=rec.path, base=files_baseline)
        if control is not None:
            control.note_record(rec, count_error=rec.path not in skip_paths)
        hold = control is not None and (control.pause_requested() or control.stop_requested())
        if hold or len(batch) >= _UPSERT_BATCH:
            flush()
    flush()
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


def _append_timing_log(
    log_path: Path, timings: dict[str, float], *, mode: str, model_requests: dict | None = None
) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    parts = [f"mode={mode}"] + [f"phase={name} {seconds:.3f}s" for name, seconds in timings.items()]
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(" ".join(parts) + "\n")
        if model_requests is not None:
            handle.write(
                f"model requests={model_requests['requests']} failed={model_requests['failed']} "
                f"seconds={model_requests['seconds']} slowest={model_requests['slowest_s']}\n"
            )


def _merge_summary_timings(
    path: Path, *, mode: str, timings: dict[str, float], model_requests: dict | None = None
) -> None:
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
    if model_requests is not None:
        data["model_requests"] = model_requests
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _now() -> str:
    return datetime.now(UTC).isoformat()
