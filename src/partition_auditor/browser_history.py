"""Download history from Chrome, Edge and Firefox profiles (FINAL_PLAN.md §4.1, §12).

The database is opened with `mode=ro&immutable=1`, so SQLite does not create a
journal or WAL beside the file on the scanned partition.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from urllib.parse import unquote, urlparse

from .readonly_io import connect_immutable


@dataclass(frozen=True)
class DownloadRecord:
    target_path: str | None
    url: str | None
    source_path: str


def is_history_file(rel_path: str) -> bool:
    parts = [part.casefold() for part in rel_path.replace("\\", "/").split("/") if part]
    return is_chromium_history(parts) or is_firefox_places(parts)


def is_chromium_history(parts: list[str]) -> bool:
    # Users/<name>/AppData/Local/Google/Chrome/User Data/<profile>/History
    # Users/<name>/AppData/Local/Microsoft/Edge/User Data/<profile>/History
    if len(parts) < 9 or parts[-1] != "history":
        return False
    if parts[:1] != ["users"] or parts[2:4] != ["appdata", "local"]:
        return False
    return parts[4:7] in (["google", "chrome", "user data"], ["microsoft", "edge", "user data"])


def is_firefox_places(parts: list[str]) -> bool:
    return (
        len(parts) >= 7
        and parts[0] == "users"
        and parts[2:4] == ["appdata", "roaming"]
        and parts[4:6] == ["mozilla", "firefox"]
        and "profiles" in parts
        and parts[-1] == "places.sqlite"
    )


def read_history(path: str) -> tuple[list[DownloadRecord], str | None]:
    """Return download rows and an error message. A message means nothing was trusted."""
    try:
        conn = connect_immutable(path)
    except sqlite3.Error as exc:
        return [], str(exc)
    try:
        tables = {row[0].casefold() for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "downloads" in tables:
            return _chrome(conn, path), None
        if "moz_places" in tables:
            return _firefox(conn, path), None
        return [], "no Chrome/Edge downloads table and no Firefox moz_places table"
    except sqlite3.Error as exc:
        return [], str(exc)
    finally:
        conn.close()


def _chrome(conn: sqlite3.Connection, path: str) -> list[DownloadRecord]:
    columns = _columns(conn, "downloads")
    target_col = "target_path" if "target_path" in columns else None
    tab_col = "tab_url" if "tab_url" in columns else None
    if target_col is None and tab_col is None:
        return []
    select = ", ".join(name for name in ("id", target_col, tab_col) if name)
    chains = _chrome_chains(conn)
    rows: list[DownloadRecord] = []
    for record in conn.execute(f"SELECT {select} FROM downloads"):
        # id is always selected first.
        index = 1
        target = None
        tab = None
        if target_col:
            target = record[index]
            index += 1
        if tab_col:
            tab = record[index]
        url = chains.get(record[0]) or tab
        if not target and not url:
            continue
        rows.append(DownloadRecord(target_path=target or None, url=url or None, source_path=path))
    return rows


def _chrome_chains(conn: sqlite3.Connection) -> dict[int, str]:
    tables = {row[0].casefold() for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "downloads_url_chains" not in tables:
        return {}
    found: dict[int, str] = {}
    query = "SELECT id, url FROM downloads_url_chains ORDER BY id, chain_index"
    for download_id, url in conn.execute(query):
        if url:
            found[download_id] = url
    return found


def _firefox(conn: sqlite3.Connection, path: str) -> list[DownloadRecord]:
    by_url: dict[str, DownloadRecord] = {}
    tables = {row[0].casefold() for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "moz_historyvisits" in tables:
        query = (
            "SELECT p.url FROM moz_places p "
            "JOIN moz_historyvisits v ON v.place_id = p.id "
            "WHERE v.visit_type = 7 AND p.url IS NOT NULL"
        )
        for (url,) in conn.execute(query):
            by_url[url] = DownloadRecord(target_path=None, url=url, source_path=path)
    if "moz_annos" in tables and "moz_anno_attributes" in tables:
        query = (
            "SELECT a.content, p.url FROM moz_annos a "
            "JOIN moz_anno_attributes attr ON attr.id = a.anno_attribute_id "
            "JOIN moz_places p ON p.id = a.place_id "
            "WHERE attr.name = 'downloads/destinationFileURI'"
        )
        for content, url in conn.execute(query):
            target = file_uri_to_path(content or "")
            by_url[url or target or ""] = DownloadRecord(target_path=target, url=url, source_path=path)
    return [row for row in by_url.values() if row.url or row.target_path]


def file_uri_to_path(uri: str) -> str | None:
    """`file:///C:/Users/Jan/a.pdf` → `C:\\Users\\Jan\\a.pdf`."""
    if not uri.casefold().startswith("file:"):
        return None
    parsed = urlparse(uri)
    path = unquote(parsed.path or "")
    if len(path) >= 3 and path[0] == "/" and path[2] == ":":
        path = path[1:]
    path = path.replace("/", "\\")
    return path or None


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1].casefold() for row in conn.execute(f"PRAGMA table_info({table})")}
