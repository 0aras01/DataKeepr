"""Export the files worth keeping to a folder. The source is only read.

`plan_export` picks the files, `space_problem` checks the destination drive, and
`ExportJob` runs one export at a time in a background thread.
"""

from __future__ import annotations

import csv
import shutil
import threading
from dataclasses import dataclass
from pathlib import Path

from .content import _sevenzip_exe
from .copy_keep import _copy_one, append_log, destination_path
from .db import Database
from .export_7z import MANIFEST_NAME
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
        destination = Path(settings.destination)
        assert_output_outside_source(plan.source, destination)
        archive = settings.format == "7z"
        problem = space_problem(destination, plan, archive=archive)
        if problem:
            raise ExportRequestError(problem)
        if archive and _sevenzip_exe() is None:
            raise ExportRequestError("7-Zip is not installed")
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                raise ExportRequestError("an export is already running", status=409)
            self._stop.clear()
            self._status = self._blank(
                state="running", format=settings.format, destination=str(destination),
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
        raise NotImplementedError("the 7z format is not wired in yet")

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
            _write_manifest(database, destination, plan, results)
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


def _write_manifest(database: Database, destination: Path, plan: ExportPlan, results: dict[str, dict]) -> None:
    """List every planned file with what happened to it; files never reached say "pending"."""
    marks = database.owner_decisions()
    destination.mkdir(parents=True, exist_ok=True)
    with (destination / MANIFEST_NAME).open("w", encoding="utf-8", newline="") as handle:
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
                    "sha256": result.get("sha256", ""),
                    "status": result.get("status", "pending"),
                }
            )
