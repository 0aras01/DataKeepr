"""Content and metadata snapshots used to prove a scan does not change the source."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path


def metadata_snapshot(root: Path) -> list[tuple]:
    """Names, modes, mtimes and link targets. Does not read file contents.

    Directory atime is omitted because listing a directory updates it. File atime is omitted
    because the kernel may flush it lazily; `test_open_read_only_does_not_stamp_atime` covers that.
    """
    rows: list[tuple] = []
    root_stat = root.lstat()
    rows.append((".", "dir", root_stat.st_mode, root_stat.st_mtime_ns))
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            path = Path(dirpath) / name
            st = path.lstat()
            rel = str(path.relative_to(root))
            if stat.S_ISLNK(st.st_mode):
                rows.append((rel, "link", os.readlink(path), st.st_mtime_ns))
            elif stat.S_ISDIR(st.st_mode):
                rows.append((rel, "dir", st.st_mode, st.st_mtime_ns))
            else:
                # atime is omitted: a content read's timestamp can be flushed lazily by the kernel,
                # which makes a before/after atime compare race. File bytes, size and mtime stay.
                rows.append((rel, "file", st.st_mode, st.st_size, st.st_mtime_ns))
    return sorted(rows)


def content_snapshot(root: Path) -> list[tuple]:
    """SHA-256 of regular files only. Symlink targets are not opened."""
    rows: list[tuple] = []
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        for name in filenames:
            path = Path(dirpath) / name
            if path.is_symlink():
                continue
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            rows.append((str(path.relative_to(root)), digest))
    return sorted(rows)
