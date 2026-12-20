"""Copy files the audit marked worth keeping. The source is only read.

Copies go to a destination the caller chooses, never inside the scanned tree.
An identical file already at the destination is skipped so a copy can resume.
Each copy is checked with SHA-256. Nothing on the source is moved or deleted.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
from pathlib import Path

from .db import Database
from .safety import assert_output_outside_source
from .scanner import open_read_only

MANIFEST_NAME = "copy_manifest.json"
LOG_NAME = "copy_log.csv"
LOG_FIELDS = ["path", "rel_path", "status", "sha256", "error"]


def destination_path(destination: Path, rel_path: str, *, platform: str | None = None) -> Path:
    """Join a relative audit path onto the destination without escaping it.

    On Windows, a long result gets the ``\\\\?\\`` prefix. Unicode segments are kept.
    """
    which = os.name if platform is None else platform
    parts = []
    for part in rel_path.replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise ValueError(f"relative path escapes the destination: {rel_path}")
        parts.append(part)
    target = destination.joinpath(*parts) if parts else destination
    text = str(target)
    if which == "nt" and not text.startswith("\\\\?\\") and len(text) >= 240:
        prefix = "\\\\?\\UNC\\" if text.startswith("\\\\") else "\\\\?\\"
        body = text.removeprefix("\\\\")
        return Path(prefix + body)
    return target


def copy_selected(out: Path | str, destination: Path | str, paths: list[str], progress=None) -> list[dict]:
    """Copy `paths` from the audited source to `destination`. Writes the log under `out`."""
    out_path = Path(out)
    database = Database(out_path / "database" / "file_audit.sqlite")
    database.open()
    try:
        source = database.get_meta("source_root")
        if not source:
            raise ValueError("audit database has no source_root")
        assert_output_outside_source(source, destination)
        results = []
        for index, path in enumerate(paths, start=1):
            result = _copy_one(database, Path(destination), path)
            results.append(result)
            append_log(out_path, result)
            if progress is not None:
                progress(result, index, len(paths))
    finally:
        database.close()
    _write_manifest(out_path, results)
    return results


def append_log(out: Path | str, result: dict) -> None:
    """Append one result to copy_log.csv under the audit folder; the header goes in a new file."""
    out_path = Path(out)
    out_path.mkdir(parents=True, exist_ok=True)
    log_path = out_path / LOG_NAME
    new_file = not log_path.exists()
    with log_path.open("a", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=LOG_FIELDS)
        if new_file:
            writer.writeheader()
        writer.writerow({key: result.get(key, "") for key in LOG_FIELDS})


def _copy_one(database: Database, destination: Path, path: str) -> dict:
    record = database.get_file(path)
    if record is None or record.is_dir:
        return {"path": path, "status": "failed", "error": "file is not in this audit"}
    if record.is_reparse_point:
        return {"path": path, "rel_path": record.rel_path, "status": "failed", "error": "refusing to follow a link"}
    source_root = Path(database.get_meta("source_root") or "")
    try:
        source_file = Path(record.path).resolve()
        if not _is_inside(source_file, source_root.resolve()):
            return {"path": path, "status": "failed", "error": "path is outside the scanned source"}
        target = destination_path(destination, record.rel_path)
        if target.exists() and _sha256(target, read_only=False) == _sha256(source_file, read_only=True):
            return {
                "path": path,
                "rel_path": record.rel_path,
                "status": "skipped",
                "sha256": _sha256(target, read_only=False),
            }
        target.parent.mkdir(parents=True, exist_ok=True)
        digest = _copy_bytes(source_file, target)
        _copy_times(source_file, target)
        if _sha256(target, read_only=False) != digest:
            target.unlink(missing_ok=True)
            return {"path": path, "rel_path": record.rel_path, "status": "failed", "error": "hash mismatch after copy"}
        return {"path": path, "rel_path": record.rel_path, "status": "copied", "sha256": digest}
    except (OSError, ValueError) as exc:
        return {"path": path, "rel_path": getattr(record, "rel_path", ""), "status": "failed", "error": str(exc)}


def _copy_bytes(source: Path, target: Path) -> str:
    digest = hashlib.sha256()
    with open_read_only(str(source)) as incoming, target.open("wb") as outgoing:
        while True:
            chunk = incoming.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            outgoing.write(chunk)
    return digest.hexdigest()


def _copy_times(source: Path, target: Path) -> None:
    stat = source.stat()
    os.utime(target, ns=(stat.st_atime_ns, stat.st_mtime_ns))


def _sha256(path: Path, *, read_only: bool) -> str:
    digest = hashlib.sha256()
    if read_only:
        handle = open_read_only(str(path))
    else:
        handle = path.open("rb")
    with handle as incoming:
        while True:
            chunk = incoming.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _is_inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _write_manifest(out: Path, results: list[dict]) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / MANIFEST_NAME).write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
