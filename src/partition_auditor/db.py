"""SQLite storage for scan results (FINAL_PLAN.md §14: SQLite + WAL, FTS5).

The database lives on the *output* disk, never on the scanned partition (§2 rule 2) — the Scan
Controller enforces that before opening a database.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self

from .models import BOOL_FIELDS, FLOAT_FIELDS, INT_FIELDS, JSON_FIELDS, SCALAR_FIELDS, FileRecord

# Scalar columns keep their declared order; JSON lists/dicts are stored as TEXT after them.
# Path is a column inside SCALAR_FIELDS, so the UNIQUE constraint must not declare it again.
_FILE_COLUMNS = SCALAR_FIELDS + JSON_FIELDS


def _sql_type(name: str) -> str:
    if name in JSON_FIELDS:
        return "TEXT"
    if name in INT_FIELDS:
        return "INTEGER"
    if name in FLOAT_FIELDS:
        return "REAL"
    if name in BOOL_FIELDS:
        return "INTEGER"
    return "TEXT"


# The owner's own keep / not-needed ("discard") decision per file. seen_size and seen_mtime
# are what the owner saw, so a later scan that finds the file changed can flag the decision.
OWNER_TABLE_SQL = (
    "CREATE TABLE IF NOT EXISTS owner_decisions (\n"
    "    path TEXT PRIMARY KEY,\n"
    "    decision TEXT NOT NULL CHECK (decision IN ('keep', 'discard')),\n"
    "    seen_size INTEGER,\n"
    "    seen_mtime REAL,\n"
    "    note TEXT NOT NULL DEFAULT '',\n"
    "    decided_at TEXT NOT NULL\n"
    ");\n"
)
_OWNER_UPSERT = (
    "INSERT INTO owner_decisions (path, decision, seen_size, seen_mtime, note, decided_at) "
    "SELECT path, ?, size, mtime, ?, ? FROM files WHERE path = ? AND coalesce(is_dir, 0) = 0 "
    "ON CONFLICT(path) DO UPDATE SET decision = excluded.decision, seen_size = excluded.seen_size, "
    "seen_mtime = excluded.seen_mtime, note = excluded.note, decided_at = excluded.decided_at"
)
_OWNER_FIELDS = ("decision", "note", "seen_size", "seen_mtime", "decided_at")

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS files (\n"
    "    id INTEGER PRIMARY KEY,\n"
    + ",\n".join(f"    {n} {_sql_type(n)}" + (" NOT NULL" if n == "path" else "") for n in _FILE_COLUMNS)
    + ",\n    UNIQUE(path)\n"
    ");\n"
    "CREATE VIRTUAL TABLE IF NOT EXISTS files_fts USING fts5(path, name, content_sample, summary);\n"
    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);\n"
    "CREATE TABLE IF NOT EXISTS installed_apps (\n"
    "    id INTEGER PRIMARY KEY,\n"
    "    name TEXT NOT NULL,\n"
    "    version TEXT,\n"
    "    publisher TEXT,\n"
    "    install_location TEXT,\n"
    "    hive TEXT NOT NULL,\n"
    "    key_path TEXT NOT NULL\n"
    ");\n"
    "CREATE TABLE IF NOT EXISTS shared_dlls (\n"
    "    id INTEGER PRIMARY KEY,\n"
    "    path TEXT NOT NULL,\n"
    "    hive TEXT NOT NULL\n"
    ");\n"
    "CREATE TABLE IF NOT EXISTS downloads (\n"
    "    id INTEGER PRIMARY KEY,\n"
    "    target_path TEXT,\n"
    "    url TEXT,\n"
    "    source_path TEXT NOT NULL\n"
    ");\n"
    "CREATE TABLE IF NOT EXISTS aux_issues (\n"
    "    id INTEGER PRIMARY KEY,\n"
    "    kind TEXT NOT NULL,\n"
    "    path TEXT NOT NULL,\n"
    "    message TEXT NOT NULL\n"
    ");\n"
    "CREATE TABLE IF NOT EXISTS ai_cache (\n"
    "    quick_hash TEXT NOT NULL,\n"
    "    model TEXT NOT NULL,\n"
    "    prompt_version INTEGER NOT NULL,\n"
    "    payload TEXT NOT NULL,\n"
    "    PRIMARY KEY (quick_hash, model, prompt_version)\n"
    ");\n"
    + OWNER_TABLE_SQL
)


class Database:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self._conn: sqlite3.Connection | None = None

    # -- lifecycle -------------------------------------------------------------------
    def open(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, isolation_level=None, timeout=2.0)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        try:
            self._conn.executescript(_SCHEMA)
        except sqlite3.DatabaseError:
            self.close()
            raise

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __enter__(self) -> Self:
        self.open()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("database not opened")
        return self._conn

    def rollback_open_transaction(self) -> None:
        """Drop a transaction left open by an interrupt. Safe to call when none is open."""
        if self._conn is None:
            return
        try:
            self._conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    def journal_mode(self) -> str:
        return str(self.conn.execute("PRAGMA journal_mode").fetchone()[0])

    # -- files -----------------------------------------------------------------------
    def upsert_file(self, rec: FileRecord) -> None:
        self.upsert_files([rec])

    def upsert_files(self, recs: Iterable[FileRecord]) -> None:
        recs = list(recs)
        if not recs:
            return
        cols = list(_FILE_COLUMNS)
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
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise

    # -- owner decisions -------------------------------------------------------------
    def set_owner_decisions(self, paths: Iterable[str], decision: str | None, note: str = "") -> int:
        """Record the owner's "keep" or "discard" (not needed) for files of this audit; None clears it.

        Directories and paths that are not files of this audit are ignored. Returns the rows changed.
        """
        if decision not in ("keep", "discard", None):
            raise ValueError("decision must be 'keep', 'discard' or None")
        if decision is None:
            rows = [(path,) for path in paths]
            sql = "DELETE FROM owner_decisions WHERE path = ?"
        else:
            decided_at = datetime.now(UTC).isoformat(timespec="seconds")
            rows = [(decision, note, decided_at, path) for path in paths]
            sql = _OWNER_UPSERT
        conn = self.conn
        before = conn.total_changes
        conn.execute("BEGIN")
        try:
            conn.executemany(sql, rows)
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        return conn.total_changes - before

    def owner_decisions(self) -> dict[str, dict]:
        """Path -> {"decision", "note", "seen_size", "seen_mtime", "decided_at"}."""
        rows = self.conn.execute(f"SELECT path, {', '.join(_OWNER_FIELDS)} FROM owner_decisions ORDER BY path")
        return {row["path"]: {key: row[key] for key in _OWNER_FIELDS} for row in rows}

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

    def replace_installation(self, apps, shared, downloads, issues) -> None:
        """Replace the application map, download list and parse issues from one scan."""
        conn = self.conn
        conn.execute("BEGIN")
        try:
            conn.execute("DELETE FROM installed_apps")
            conn.execute("DELETE FROM shared_dlls")
            conn.execute("DELETE FROM downloads")
            conn.execute("DELETE FROM aux_issues")
            conn.executemany(
                "INSERT INTO installed_apps (name, version, publisher, install_location, hive, key_path) "
                "VALUES (?,?,?,?,?,?)",
                [(app.name, app.version, app.publisher, app.install_location, app.hive, app.key_path) for app in apps],
            )
            conn.executemany(
                "INSERT INTO shared_dlls (path, hive) VALUES (?,?)",
                [(item.path, item.hive) for item in shared],
            )
            conn.executemany(
                "INSERT INTO downloads (target_path, url, source_path) VALUES (?,?,?)",
                [(item.target_path, item.url, item.source_path) for item in downloads],
            )
            conn.executemany(
                "INSERT INTO aux_issues (kind, path, message) VALUES (?,?,?)",
                [(kind, path, message) for kind, path, message in issues],
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

    def list_installed_apps(self) -> list[sqlite3.Row]:
        return list(
            self.conn.execute("SELECT name, version, publisher, install_location FROM installed_apps ORDER BY name")
        )

    def list_downloads(self) -> list[sqlite3.Row]:
        return list(self.conn.execute("SELECT target_path, url, source_path FROM downloads ORDER BY target_path"))

    def put_ai_cache(self, quick_hash: str, model: str, prompt_version: int, payload: dict) -> None:
        self.conn.execute(
            "INSERT INTO ai_cache (quick_hash, model, prompt_version, payload) VALUES (?,?,?,?) "
            "ON CONFLICT(quick_hash, model, prompt_version) DO UPDATE SET payload=excluded.payload",
            (quick_hash, model, prompt_version, json.dumps(payload, ensure_ascii=False)),
        )

    def get_ai_cache(self, quick_hash: str, model: str, prompt_version: int) -> dict | None:
        row = self.conn.execute(
            "SELECT payload FROM ai_cache WHERE quick_hash=? AND model=? AND prompt_version=?",
            (quick_hash, model, prompt_version),
        ).fetchone()
        if not row:
            return None
        return json.loads(row[0])

    def list_issues(self) -> list[sqlite3.Row]:
        return list(self.conn.execute("SELECT kind, path, message FROM aux_issues ORDER BY path"))

    # -- conversion ------------------------------------------------------------------
    @staticmethod
    def _to_db(col: str, value: Any) -> Any:
        if value is None:
            return None
        if col in JSON_FIELDS:
            # Lists and dicts (ADS names, reasons, evidence, AI verdict) are not SQLite types.
            return json.dumps(value, ensure_ascii=False)
        if col in BOOL_FIELDS:
            return int(bool(value))
        return value

    @staticmethod
    def _from_row(row: sqlite3.Row) -> FileRecord:
        kw: dict[str, Any] = {}
        for col in _FILE_COLUMNS:
            v = row[col]
            if col in JSON_FIELDS and v is not None:
                v = json.loads(v)
            elif col in BOOL_FIELDS and v is not None:
                v = bool(v)
            kw[col] = v
        return FileRecord(**kw)
