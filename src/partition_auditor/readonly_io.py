"""Read helpers that do not create journals, sidecars or temporary files beside the source."""

from __future__ import annotations

import sqlite3
from pathlib import Path


def read_bytes(path: str) -> bytes:
    """Read a file with a read-only descriptor. The file is not created or truncated."""
    with open(path, "rb") as handle:
        return handle.read()


def connect_immutable(path: str) -> sqlite3.Connection:
    """Open a SQLite file with `mode=ro&immutable=1`.

    Immutable mode refuses to create a rollback journal or WAL next to the file,
    which is required for browser history on the scanned partition (FINAL_PLAN.md §12).
    """
    uri = Path(path).resolve().as_uri() + "?mode=ro&immutable=1"
    return sqlite3.connect(uri, uri=True)
