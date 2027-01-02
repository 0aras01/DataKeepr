"""Folder totals and the per-folder state sent to the model (folders first).

The walk collects metadata only; this module turns the flat record list into a
tree of folders with totals that include their subfolders. The totals are used
twice: as the folder pass input (path, sizes, counts, dates, top extensions)
and later as the persisted per-folder summary in the ``folders`` table.
"""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from .models import FileRecord


@dataclass
class FolderNode:
    rel_path: str  # "" is the scan root
    path: str
    parent: str | None
    depth: int
    own_files: list[FileRecord]  # directly inside
    children: list[str] = field(default_factory=list)  # rel paths
    files_total: int = 0  # with subfolders, as are all fields below
    size_total: int = 0
    oldest: float | None = None
    newest: float | None = None
    by_ext: dict[str, tuple[int, int]] = field(default_factory=dict)  # ext -> (files, bytes)


def build_tree(records: Iterable[FileRecord]) -> dict[str, FolderNode]:
    """Group records by folder, root at rel_path "". Non-recursive.

    Only directory records give a folder a row; ``_merge`` then folds every
    folder's own files and its children's totals up the tree. Reparse points
    and offline placeholders are not entered, so they add no files.
    """
    own: dict[str, list[FileRecord]] = {}
    parent_of: dict[str, str] = {}
    path_of: dict[str, str] = {}
    for rec in records:
        if rec.is_dir:
            # A directory record is the folder itself: create its node, and its files
            # (none, directly) live there. Non-dir records are bucketed by parent.
            rel = rec.rel_path
            if rel != "":
                parent_of[rel] = folder_of(rel)
            path_of[rel] = rec.path.rstrip("\\/") or rec.path
            own.setdefault(rel, [])
        else:
            folder = folder_of(rec.rel_path)
            own.setdefault(folder, []).append(rec)
            if folder != "":
                parent_of[folder] = folder_of(folder)
            path_of[folder] = rec.path[: len(rec.path) - len(rec.name)].rstrip("\\/")

    nodes: dict[str, FolderNode] = {
        rel: FolderNode(
            rel_path=rel,
            path=path_of.get(rel, rel),
            parent=parent_of.get(rel),
            depth=0 if rel == "" else rel.count("/") + 1,
            own_files=own.get(rel, []),
        )
        for rel in set(parent_of) | set(own)
    }
    # Every file's folder is a node even when no directory record named it; and the
    # root always exists, even with no file directly in it.
    for folder in own:
        nodes.setdefault(folder, FolderNode(rel_path=folder, path=path_of.get(folder, folder),
                                            parent=parent_of.get(folder), depth=0 if folder == "" else folder.count("/") + 1,
                                            own_files=own.get(folder, [])))
    nodes.setdefault(
        "", FolderNode(rel_path="", path=path_of.get("", ""), parent=None, depth=0, own_files=own.get("", []))
    )
    for rel, node in nodes.items():
        parent = node.parent
        if parent is not None:
            nodes[parent].children.append(rel)
    for rel in list(nodes):
        _merge(nodes, rel)
    return nodes


def _merge(nodes: dict[str, FolderNode], rel: str) -> None:
    """Fold own files and children totals into a node, deep-first, iteratively.

    ``children`` holds descendant *immediate* child rel paths; parents_orders
    tracks, per node, how many children have been merged so far so a deep tree
    never recurses (a scan of a million files must not hit the recursion limit).
    """
    orders: dict[str, int] = {}
    stack = [rel]
    while stack:
        current = stack[-1]
        node = nodes[current]
        order = orders.get(current, 0)
        if order < len(node.children):
            orders[current] = order + 1
            stack.append(node.children[order])
            continue
        stack.pop()
        _absorb(node, nodes)


def _absorb(node: FolderNode, nodes: dict[str, FolderNode]) -> None:
    files, size = 0, 0
    oldest, newest = None, None
    ext: Counter = Counter()
    by_bytes: dict[str, int] = {}
    for rec in node.own_files:
        if rec.is_dir:
            continue
        if rec.is_reparse_point or rec.is_offline:
            continue  # not entered; they carry no files below
        files += 1
        size += rec.size or 0
        key = rec.ext or "(none)"
        ext[key] += 1
        by_bytes[key] = by_bytes.get(key, 0) + (rec.size or 0)
        oldest = _minmax(oldest, rec.mtime)
        newest = _minmax(newest, rec.mtime, want_max=True)
    for child in node.children:
        kid = nodes[child]
        files += kid.files_total
        size += kid.size_total
        oldest = _minmax(oldest, kid.oldest)
        newest = _minmax(newest, kid.newest, want_max=True)
        for key, (count, bytes_) in kid.by_ext.items():
            ext[key] += count
            by_bytes[key] = by_bytes.get(key, 0) + bytes_
    node.files_total = files
    node.size_total = size
    node.oldest = oldest
    node.newest = newest
    node.by_ext = {key: (count, by_bytes.get(key, 0)) for key, count in ext.items()}


def _minmax(current, value, *, want_max: bool = False) -> float | None:
    if value is None:
        return current
    if current is None:
        return value
    return max(current, value) if want_max else min(current, value)


def folder_of(rel_path: str) -> str:
    """Parent folder of a rel_path; "" is the scan root."""
    return rel_path.rsplit("/", 1)[0] if "/" in rel_path else ""


def jev_state(node: FolderNode, tree: dict[str, FolderNode], *, max_names: int = 150) -> dict:
    """The folder as the Jev prompt sees it, plus the totals the owner may review.

    Deterministic in ``node``'s contents: sorting is by name and the extension
    ranking is stable, so the JSON is a usable cache key for any record order.
    """
    files = sorted(node.own_files, key=lambda rec: rec.name.casefold())
    names = [{"name": rec.name, "size": rec.size or 0, "date": _day(rec.mtime)} for rec in files[:max_names]]
    subs = sorted(node.children, key=lambda rel: tree[rel].rel_path.casefold())
    subfolders = [
        {
            "name": tree[rel].rel_path.rsplit("/", 1)[-1],
            "files": tree[rel].files_total,
            "bytes": tree[rel].size_total,
            "top_extensions": [ext for ext, _ in _top_exts(tree[rel])[:3]],
        }
        for rel in subs
    ]
    extensions = [{"ext": ext, "files": count, "bytes": bytes_} for ext, (count, bytes_) in _top_exts(node)]
    return {
        "path": node.path,
        "size_total": node.size_total,
        "files_total": node.files_total,
        "oldest": _day(node.oldest),
        "newest": _day(node.newest),
        "extensions": extensions,
        "files": names,
        "more_files": max(0, len(node.own_files) - max_names),
        "subfolders": subfolders,
        "more_subfolders": 0,
    }


def _top_exts(node: FolderNode) -> list[tuple[str, tuple[int, int]]]:
    """Extension ranking: most files first, then by name."""
    return sorted(node.by_ext.items(), key=lambda item: (-item[1][0], item[0]))


def _day(stamp) -> str | None:
    if stamp is None:
        return None
    try:
        return time.strftime("%Y-%m-%d", time.gmtime(stamp))
    except (OSError, OverflowError, ValueError):
        return None