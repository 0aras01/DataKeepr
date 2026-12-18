"""Folder pass: the model describes each folder once, before the file passes.

The role is context for every file in the folder and a brake on model DELETEs
(engine._apply_model). It never moves a file to List 2 by itself.
"""

from __future__ import annotations

import json
import time
from collections import Counter

ROLES = frozenset({"user_content", "reproducible", "mixed", "unknown"})
MAX_FILES = 150
MAX_SUBFOLDERS = 50

_SYSTEM = (
    "You describe folders on an old Windows disk for Partition Auditor. The owner wants to rescue "
    "private files and unique information; anything that can be installed, downloaded or built again "
    "has no value to them. For each folder, judge what the folder is as a whole from its file and "
    "subfolder names, sizes and dates. role is one of: user_content (mainly the owner's own files: "
    "documents, photos, projects and source code, game saves, notes), reproducible (installed or "
    "downloaded software, build output, caches, system data), mixed (both), unknown (the names do "
    "not tell). what is at most 15 words. unique lists names of files or subfolders directly in this "
    "folder that hold unique user data, or is empty. Use the path string you were given. "
    'Reply with one JSON object and no markdown: {"results": [{"path": "...", "role": "...", '
    '"what": "...", "unique": ["..."]}]}.'
)


def folder_of(rel_path: str) -> str:
    """Parent folder of a rel_path; "" is the scan root."""
    return rel_path.rsplit("/", 1)[0] if "/" in rel_path else ""


def folder_inputs(records, wanted: dict[str, str]) -> dict[str, dict]:
    """Model input for each wanted folder (rel_path -> absolute path), built from records only."""
    files: dict[str, list] = {}
    subs: dict[str, list] = {}
    for rec in records:
        bucket = subs if rec.is_dir else files
        bucket.setdefault(folder_of(rec.rel_path), []).append(rec)
    return {rel: _folder_input(path, files.get(rel, []), subs.get(rel, []), files) for rel, path in wanted.items()}


def _folder_input(path: str, own: list, dirs: list, files: dict[str, list]) -> dict:
    own = sorted(own, key=lambda rec: rec.name.casefold())
    dirs = sorted(dirs, key=lambda rec: rec.name.casefold())
    return {
        "path": path,
        "files": [{"name": rec.name, "size": rec.size, "modified": _day(rec.mtime)} for rec in own[:MAX_FILES]],
        "more_files": max(0, len(own) - MAX_FILES),
        "extension_counts": dict(Counter(rec.ext or "(none)" for rec in own).most_common()),
        "subfolders": [_subfolder(rec, files.get(rec.rel_path, [])) for rec in dirs[:MAX_SUBFOLDERS]],
        "more_subfolders": max(0, len(dirs) - MAX_SUBFOLDERS),
    }


def _subfolder(rec, inside: list) -> dict:
    top = Counter(child.ext or "(none)" for child in inside).most_common(3)
    return {"name": rec.name, "files": len(inside), "top_extensions": [ext for ext, _ in top]}


def _day(stamp) -> str | None:
    if stamp is None:
        return None
    try:
        return time.strftime("%Y-%m-%d", time.gmtime(stamp))
    except (OSError, OverflowError, ValueError):
        return None


def validate_folder_answer(item, expected_path: str) -> dict | None:
    """A usable folder role, or None. An unusable answer means no role: no context, no brake."""
    if not isinstance(item, dict) or item.get("path") != expected_path:
        return None
    role = item.get("role")
    if not isinstance(role, str) or role not in ROLES:
        return None
    what = item.get("what")
    unique = item.get("unique")
    names = unique if isinstance(unique, list) else []
    cleaned = {name.strip().rstrip("/\\").casefold() for name in names if isinstance(name, str) and name.strip()}
    return {
        "path": expected_path,
        "role": role,
        "what": what.strip()[:200] if isinstance(what, str) else "",
        "unique": sorted(cleaned),
    }


def folder_messages(items: list[dict]) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": _SYSTEM},
        {"role": "user", "content": json.dumps({"folders": items}, ensure_ascii=False)},
    ]
