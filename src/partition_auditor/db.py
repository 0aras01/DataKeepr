"""SQLite storage for scan results (FINAL_PLAN.md §14: SQLite + WAL, FTS5).

The database lives on the *output* disk, never on the scanned partition (§2 rule 2) — the Scan
Controller enforces that before opening a database.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Iterable, Iterator

from .models import BOOL_FIELDS, FLOAT_FIELDS, INT_FIELDS, JSON_FIELDS, SCALAR_FIELDS, FileRecord


def _sql_type(name: str) -> str:
    if name in INT_FIELDS:
        return "INTEGER"
    if name in FLOAT_FIELDS:
        return "REAL"
    if name in BOOL_FIELDS:
        return "INTEGER"
    return "TEXT"


_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS files (\n"
    "    id INTEGER PRIMARY KEY,\n"
    + ",\n".join(f"    {n} {_sql_type(n)}" for n in SCALAR_FIELDS)
    + ",\n    path TEXT NOT NULL UNIQUE\n"
    ");\n"
    "CREATE UNIQUE INDEX IF NOT EXISTS files_path ON files(path);\n"
    "CREATE VIRTUAL TABLE IF NOT EXISTS files_fts USING fts5(path, name, content_sample, summary);\n"
    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);\n"
)
# path is declared twice if we just append it; build columns without the duplicate instead.
_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS files (\n"
    "    id INTEGER PRIMARY KEY,\n"
    + ",\n".join(
        f"    {n} {_sql_type(n)}" + (" NOT NULL" if n == "path" else "") for n in SCALAR_FIELDS
    )
    + ",\n    UNIQUE(path)\n"
    ");\n"
    "CREATE VIRTUAL TABLE IF NOT EXISTS files_fts USING fts5(path, name, content_sample, summary);\n"
    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);\n"
)


class Database:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self._conn: sqlite3.Connection | None = None

    # -- lifecycle -------------------------------------------------------------------
    def open(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, isolation_level=None)  # autocommit; explicit txns below
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript(_SCHEMA)

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __enter__(self) -> "Database":
        self.open()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("database not opened")
        return self._conn

    def journal_mode(self) -> str:
        return str(self.conn.execute("PRAGMA journal_mode").fetchone()[0])

    # -- files -----------------------------------------------------------------------
    def upsert_file(self, rec: FileRecord) -> None:
        self.upsert_files([rec])

    def upsert_files(self, recs: Iterable[FileRecord]) -> None:
        recs = list(recs)
        if not recs:
            return
        cols = list(SCALAR_FIELDS)
        placeholders = ", ".join("?" for _ in cols)
        updates = ", ".join(f"{c}=excluded.{c}" for c in cols if c != "path")
        sql = f"INSERT INTO files ({', '.join(cols)}) VALUES ({placeholders}) ON CONFLICT(path) DO UPDATE SET {updates}"
        rows = [tuple(self._to_db(c, getattr(r, c)) for c in cols) for r in recs]
        conn = self.conn
        conn.execute("BEGIN")
        try:
            conn.executemany(sql, rows)
            for r in recs:
                rowid = conn.execute("SELECT id FROM files WHERE path=?", (r.path,)).fetchone()[0]
                conn.execute("DELETE FROM files_fts WHERE rowid=?", (rowid,))
                if not r.is_dir:
                    conn.execute(
                        "INSERT INTO files_fts(rowid, path, name, content_sample, summary) VALUES (?,?,?,?,?)",
                        (rowid, r.path, r.name, r.content_sample or "", r.summary or ""),
                    )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

    def get_file(self, path: str) -> FileRecord | None:
        row = self.conn.execute("SELECT * FROM files WHERE path=?", (path,)).fetchone()
        return self._from_row(row) if row else None

    def iter_files(self, where: str | None = None, order: str = "path") -> Iterator[FileRecord]:
        sql = "SELECT * FROM files"
        if where:
            sql += f" WHERE {where}"
        sql += f" ORDER BY {order}"
        for row in self.conn.execute(sql):
            yield self._from_row(row)

    def count(self, where: str | None = None) -> int:
        sql = "SELECT COUNT(*) FROM files"
        if where:
            sql += f" WHERE {where}"
        return int(self.conn.execute(sql).fetchone()[0])

    def search(self, query: str, limit: int = 200) -> list[str]:
        """FTS5 search over path, name, content sample and summary. Returns paths."""
        tokens = [t for t in query.replace('"', " ").split() if t]
        if not tokens:
            return []
        match = " ".join('"' + t + '"' for t in tokens)
        rows = self.conn.execute(
            "SELECT f.path FROM files_fts JOIN files f ON f.id = files_fts.rowid "
            "WHERE files_fts MATCH ? ORDER BY rank LIMIT ?",
            (match, limit),
        )
        return [r[0] for r in rows]

    def execute(self, sql: str, params: tuple = ()) -> None:
        self.conn.execute(sql, params)

    # -- meta ------------------------------------------------------------------------
    def set_meta(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT INTO meta(key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )

    def get_meta(self, key: str, default: str | None = None) -> str | None:
        row = self.conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    # -- conversion ------------------------------------------------------------------
    @staticmethod
    def _to_db(col: str, value: Any) -> Any:
        if value is None:
            return None
        if col in BOOL_FIELDS:
            return int(bool(value))
        return value

    @staticmethod
    def _from_row(row: sqlite3.Row) -> FileRecord:
        kw: dict[str, Any] = {}
        for col in SCALAR_FIELDS:
            v = row[col]
            if col in BOOL_FIELDS and v is not None:
                v = bool(v)
            kw[col] = v
        rec = FileRecord(**kw)
        return rec
