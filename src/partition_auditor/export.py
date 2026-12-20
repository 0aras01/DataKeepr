"""Export the files worth keeping to a folder. The source is only read.

`plan_export` picks the files, `space_problem` checks the destination drive, and
`ExportJob` runs one export at a time in a background thread.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

from .copy_keep import destination_path
from .db import Database

SELECTIONS = ("list1", "keep", "paths")
SELECT_MESSAGE = "select must be list1, keep or paths"
_RULE = {"list1": "list_ = '1'", "keep": "verdict = 'KEEP'"}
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
    with Database(Path(out) / "database" / "file_audit.sqlite") as db:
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
            rule = _RULE[select].replace("list_", "f.list_").replace("verdict", "f.verdict")
            rows = conn.execute(
                f"{base}(({rule} AND o.decision IS NOT 'discard') OR o.decision = 'keep')"
            ).fetchall()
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
