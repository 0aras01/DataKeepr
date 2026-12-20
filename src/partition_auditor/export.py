"""Export the files worth keeping to a folder. The source is only read.

`plan_export` picks the files, `space_problem` checks the destination drive, and
`ExportJob` runs one export at a time in a background thread.
"""

from __future__ import annotations

import csv
import shutil
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .content import _sevenzip_exe
from .copy_keep import _copy_one, append_log, destination_path
from .db import Database
from .export_7z import (
    MANIFEST_NAME,
    STOPPED_EXIT_CODE,
    archive_command,
    check_options,
    knows_keep_access_time,
    run_archive,
    verify_archive,
)
from .safety import assert_output_outside_source

SELECTIONS = ("list1", "keep", "paths")
SELECT_MESSAGE = "select must be list1, keep or paths"
_RULE = {"list1": "f.list_ = '1'", "keep": "f.verdict = 'KEEP'"}
_HEADROOM = 64 * 2**20  # the log, the manifest and 7-Zip's own temporary data
_CHUNK = 500


@dataclass(frozen=True)
class ExportFile:
    path: str
    rel_path: str
    size: int


@dataclass
class ExportPlan:
    source: str
    files: list[ExportFile]

    @property
    def total_bytes(self) -> int:
        return sum(item.size for item in self.files)


def plan_export(out: Path | str, select: str, paths: list[str] | None = None) -> ExportPlan:
    """Files to save, in rel_path order. There is no default: the owner chooses.

    `list1` is List 1 without the files marked "discard", plus every file marked "keep".
    `keep` is the KEEP verdict plus "keep" marks. `paths` is exactly the given paths.
    """
    if select not in SELECTIONS:
        raise ValueError(SELECT_MESSAGE)
    base = (
        "SELECT f.path, f.rel_path, coalesce(f.size, 0) FROM files f "
        "LEFT JOIN owner_decisions o ON o.path = f.path WHERE coalesce(f.is_dir, 0) = 0 AND "
    )
    db_path = Path(out) / "database" / "file_audit.sqlite"
    if not db_path.is_file():  # opening it would create an empty one
        raise ValueError(f"no scan database under {out}")
    with Database(db_path) as db:
        source = db.get_meta("source_root")
        if not source:
            raise ValueError("audit database has no source_root")
        conn = db.conn
        if select == "paths":
            rows = []
            wanted = list(dict.fromkeys(paths or []))
            for start in range(0, len(wanted), _CHUNK):
                chunk = wanted[start : start + _CHUNK]
                marks = ",".join("?" * len(chunk))
                rows += conn.execute(f"{base}f.path IN ({marks})", chunk).fetchall()
        else:
            rule = _RULE[select]
            rows = conn.execute(f"{base}(({rule} AND o.decision IS NOT 'discard') OR o.decision = 'keep')").fetchall()
    files = [ExportFile(path=row[0], rel_path=row[1], size=int(row[2])) for row in rows]
    files.sort(key=lambda item: item.rel_path)
    return ExportPlan(source=source, files=files)


def space_problem(destination: Path, plan: ExportPlan, *, archive: bool) -> str | None:
    """None when the destination's drive has room; otherwise a sentence for the owner.

    An archive needs the whole plan (no compression assumed). A folder needs the files that
    are not already there with the same size.
    """
    if archive:
        needed = plan.total_bytes
    else:
        needed = 0
        for item in plan.files:
            try:
                present = destination_path(destination, item.rel_path).stat().st_size == item.size
            except (OSError, ValueError):
                present = False
            if not present:
                needed += item.size
    anchor = Path(destination).absolute()
    while not anchor.exists() and anchor != anchor.parent:
        anchor = anchor.parent
    free = shutil.disk_usage(anchor).free
    if free < needed + _HEADROOM:
        drive = anchor.drive or str(anchor)
        return f"{drive} has {free / 1e9:.1f} GB free; this export needs about {needed / 1e9:.1f} GB"
    return None


class ExportRequestError(Exception):
    """A request the owner can fix; `status` is the HTTP code the page shows."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


@dataclass
class ExportSettings:
    select: str | None = None  # no default: list1, keep or paths
    paths: list[str] | None = None
    format: str = "folder"  # folder or 7z
    destination: str = ""
    level: str = "fast"
    volume_size: str | None = None


_MANIFEST_FIELDS = ["rel_path", "size", "mtime", "verdict", "category", "owner_decision", "sha256", "status"]


class ExportJob:
    """One export at a time, in a background thread. `stop()` never waits."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._status = self._blank()
        self._archive = Path()

    @staticmethod
    def _blank(**extra) -> dict:
        status = {
            "state": "idle", "format": "", "destination": "", "archive": "",
            "files_done": 0, "files_total": 0, "bytes_done": 0, "bytes_total": 0,
            "current": "", "copied": 0, "skipped": 0, "failed": 0, "changed": 0,
            "failures": [], "error": "",
        }  # fmt: skip
        status.update(extra)
        return status

    def status(self) -> dict:
        with self._lock:
            snapshot = dict(self._status)
            snapshot["failures"] = list(snapshot["failures"])
            return snapshot

    def start(self, out: Path | str, settings: ExportSettings) -> dict:
        if settings.select not in SELECTIONS:
            raise ExportRequestError(SELECT_MESSAGE)
        if settings.format not in ("folder", "7z"):
            raise ExportRequestError("format must be folder or 7z")
        if not settings.destination:
            raise ExportRequestError("choose a destination")
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                raise ExportRequestError("an export is already running", status=409)
        plan = plan_export(out, settings.select, settings.paths)
        if not plan.files:
            raise ExportRequestError("nothing to export: no file of the audit matches this choice")
        destination = Path(settings.destination)
        assert_output_outside_source(plan.source, destination)
        archive = settings.format == "7z"
        problem = space_problem(destination, plan, archive=archive)
        if problem:
            raise ExportRequestError(problem)
        if archive and _sevenzip_exe() is None:
            raise ExportRequestError("7-Zip is not installed")
        archive_path = Path()
        if archive:
            try:
                check_options(settings.level, settings.volume_size)
            except ValueError as error:
                raise ExportRequestError(str(error)) from error
            if any(item.rel_path == MANIFEST_NAME for item in plan.files):
                raise ExportRequestError(f"a planned file is named {MANIFEST_NAME}, the name the archive's manifest uses")
            archive_path = destination / f"partition-audit-{datetime.now():%Y%m%d-%H%M%S}.7z"
            for existing in (archive_path, archive_path.with_name(archive_path.name + ".001")):
                if existing.exists():
                    raise ExportRequestError(f"{existing} already exists; try again in a moment")
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                raise ExportRequestError("an export is already running", status=409)
            self._stop.clear()
            self._archive = archive_path
            self._status = self._blank(
                state="running", format=settings.format, destination=str(destination),
                archive=str(archive_path) if archive else "",
                files_total=len(plan.files), bytes_total=plan.total_bytes,
            )  # fmt: skip
            self._thread = threading.Thread(
                target=self._run, args=(Path(out), settings, plan, destination), daemon=True
            )
            self._thread.start()
        return self.status()

    def stop(self) -> dict:
        """Set the stop flag and return at once; the export ends after the file in progress."""
        self._stop.set()
        with self._lock:
            if self._status["state"] == "running":
                self._status["state"] = "stopping"
        return self.status()

    def wait(self, timeout: float | None = None) -> dict:
        thread = self._thread
        if thread is not None:
            thread.join(timeout)
        return self.status()

    def _update(self, **changes) -> None:
        with self._lock:
            self._status.update(changes)

    def _run(self, out: Path, settings: ExportSettings, plan: ExportPlan, destination: Path) -> None:
        try:
            if settings.format == "7z":
                stopped = self._run_archive(out, settings, plan, destination)
            else:
                stopped = self._run_folder(out, plan, destination)
            self._update(state="stopped" if stopped else "finished", current="")
        except Exception as exc:  # noqa: BLE001 - the thread must always leave a final state
            self._update(state="failed", error=str(exc), current="")

    def _run_archive(self, out: Path, settings: ExportSettings, plan: ExportPlan, destination: Path) -> bool:
        """Archive the planned files into a new 7z in the destination. Returns True when stopped."""
        archive = self._archive
        stem = archive.stem
        first = archive.with_name(archive.name + ".001") if settings.volume_size else archive
        self._update(archive=str(first))
        work = destination / f".{stem}.tmp"
        work.mkdir(parents=True, exist_ok=True)
        try:
            database = Database(out / "database" / "file_audit.sqlite")
            database.open()
            try:
                _write_manifest(database, work / MANIFEST_NAME, plan, {}, default_status="", sha_from_audit=True)
            finally:
                database.close()
            list_file = work / "list.txt"
            lines = [item.rel_path for item in plan.files] + [str(work / MANIFEST_NAME)]
            with list_file.open("w", encoding="utf-8", newline="") as handle:
                handle.write("\n".join(lines) + "\n")
            exe = _sevenzip_exe()
            command = archive_command(
                exe, archive, list_file, work,
                level=settings.level, volume_size=settings.volume_size,
                keep_access_time=knows_keep_access_time(exe, work),
            )  # fmt: skip
            total_files, total_bytes = len(plan.files), plan.total_bytes

            def progress(percent: int) -> None:
                self._update(files_done=total_files * percent // 100, bytes_done=total_bytes * percent // 100)

            code, tail = run_archive(command, plan.source, progress, self._stop)
            if code == STOPPED_EXIT_CODE and self._stop.is_set():
                _remove_archive(archive)
                return True
            if code not in (0, 1):
                raise RuntimeError(f"7-Zip failed with exit code {code}: {tail.strip()}")
            expected = {item.rel_path: item.size for item in plan.files}
            problems, fatal = verify_archive(exe, first, expected)
            if fatal:
                raise RuntimeError(fatal)
            by_path = {item.rel_path: item.path for item in plan.files}
            results = {by_path[problem["rel_path"]]: problem for problem in problems}
            database = Database(out / "database" / "file_audit.sqlite")
            database.open()
            try:
                _write_manifest(database, destination / f"{stem}.csv", plan, results, default_status="archived", sha_from_audit=True)
            finally:
                database.close()
            changed = sum(problem["status"] == "changed" for problem in problems)
            with self._lock:
                self._status.update(
                    files_done=total_files, bytes_done=total_bytes, changed=changed,
                    failed=len(problems) - changed, copied=total_files - len(problems),
                    failures=[{"rel_path": p["rel_path"], "error": p["error"]} for p in problems[:50]],
                )  # fmt: skip
            return False
        except Exception:
            _remove_archive(archive)  # a broken archive must not look like a finished backup
            raise
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def _run_folder(self, out: Path, plan: ExportPlan, destination: Path) -> bool:
        """Copy the planned files. Returns True when stopped before all were done."""
        results: dict[str, dict] = {}
        stopped = False
        database = Database(out / "database" / "file_audit.sqlite")
        database.open()
        try:
            for item in plan.files:
                if self._stop.is_set():
                    stopped = True
                    break
                self._update(current=item.rel_path)
                result = _copy_one(database, destination, item.path)
                results[item.path] = result
                append_log(out, result)
                self._count(result, item)
            _write_manifest(database, destination / MANIFEST_NAME, plan, results)
        finally:
            database.close()
        return stopped

    def _count(self, result: dict, item: ExportFile) -> None:
        state = result["status"] if result["status"] in ("copied", "skipped", "failed") else "failed"
        with self._lock:
            self._status[state] += 1
            self._status["files_done"] += 1
            self._status["bytes_done"] += item.size
            if state == "failed" and len(self._status["failures"]) < 50:
                self._status["failures"].append({"rel_path": item.rel_path, "error": result.get("error", "")})


def _remove_archive(archive: Path) -> None:
    """Delete a partial archive and its volumes (`<name>.7z`, `<name>.7z.001`, ...)."""
    for leftover in archive.parent.glob(archive.name + "*"):
        leftover.unlink(missing_ok=True)


def _write_manifest(
    database: Database,
    target: Path,
    plan: ExportPlan,
    results: dict[str, dict],
    *,
    default_status: str = "pending",
    sha_from_audit: bool = False,
) -> None:
    """List every planned file with what happened to it; files never reached get `default_status`.

    `sha_from_audit` takes the hash from the audit record (an archive has no copy to hash).
    """
    marks = database.owner_decisions()
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=_MANIFEST_FIELDS)
        writer.writeheader()
        for item in plan.files:
            record = database.get_file(item.path)
            result = results.get(item.path, {})
            writer.writerow(
                {
                    "rel_path": item.rel_path,
                    "size": item.size,
                    "mtime": getattr(record, "mtime", "") if record else "",
                    "verdict": getattr(record, "verdict", "") or "" if record else "",
                    "category": getattr(record, "category", "") or "" if record else "",
                    "owner_decision": marks.get(item.path, {}).get("decision", ""),
                    "sha256": result.get("sha256") or (getattr(record, "sha256", "") or "" if sha_from_audit and record else ""),
                    "status": result.get("status", default_status),
                }
            )
