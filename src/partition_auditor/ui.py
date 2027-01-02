"""Local page to run a scan and export the files worth keeping. Binds to 127.0.0.1 only.

The scan uses the same options as ``partition-auditor scan``. Pause holds the
worker between committed files. Stop records an interrupted scan that can be
resumed. The page pages long file lists, remembers the last paths, and can browse for a folder.
Nothing on the scanned disk is written, moved, renamed, or deleted.
An export runs in the background through export.ExportJob, which only reads the scanned tree.
An export and a scan never run at the same time.
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .classifier import (
    LLMUnreachable,
    UrllibChatClient,
    check_endpoint,
    config_from_rules,
    list_models,
    resolve_api_key,
)
from .db import Database
from .export import ExportJob, ExportRequestError, ExportSettings, plan_export
from .jev import JevFolderClient, check_jev
from .report import rebuild_reports
from .scan_session import ScanRequestError, ScanSession, parse_scan_settings

BIND_HOST = "127.0.0.1"

def _load_page() -> str:
    """The page is three files in web/; the server sends them as one document."""
    web = resources.files("partition_auditor") / "web"
    read = lambda name: (web / name).read_text(encoding="utf-8")
    return (
        read("index.html")
        .replace("<!--APP_CSS-->", "<style>\n" + read("app.css") + "</style>")
        .replace("<!--APP_JS-->", "<script>\n" + read("app.js") + "</script>")
    )


_PAGE = _load_page()
_MAX_BODY = 64 * 1024 * 1024  # a long list of paths to export fits; a hostile page cannot fill the memory


def _model_number(body: dict, key: str, default: float | None, low: float, high: float) -> float | None:
    value = body.get(key)
    if value is None or value == "":
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
        raise ScanRequestError(f"{key} must be a number from {low:g} to {high:g}")
    return float(value)


def _export_settings(body: dict) -> ExportSettings:
    """The export card's fields. Only the types are checked here; ExportJob.start checks the values."""
    text = {}
    for key in ("select", "format", "destination", "level", "volume_size"):
        value = body.get(key)
        if value is not None and not isinstance(value, str):
            raise ExportRequestError(f"{key} must be text")
        text[key] = (value or "").strip()
    paths = body.get("paths")
    if paths is not None and not (isinstance(paths, list) and all(isinstance(item, str) for item in paths)):
        raise ExportRequestError("paths must be a list of file paths")
    if text["select"] == "paths" and not paths:
        raise ExportRequestError("select at least one file")
    return ExportSettings(
        select=text["select"] or None,
        paths=paths,
        format=text["format"] or "folder",
        destination=text["destination"],
        level=text["level"] or "fast",
        volume_size=text["volume_size"] or None,
    )


class AuditHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def do_GET(self) -> None:
        if self._refused():
            return
        parsed = urlparse(self.path)
        if parsed.path == "/":
            body = _PAGE.encode("utf-8")
            self._send(200, "text/html; charset=utf-8", body)
            return
        if parsed.path == "/api/scan":
            status = {
                **self.server.scan_session.status(self.server.audit_out),
                "preset": self.server.preset,
                "preset_api_key": self.server.preset_api_key,
            }
            payload = json.dumps(status, ensure_ascii=False).encode("utf-8")
            self._send(200, "application/json; charset=utf-8", payload)
            return
        if parsed.path == "/api/export/status":
            self._send_json(200, self.server.export_job.status())
            return
        if parsed.path == "/api/export/summary":
            self._export_summary()
            return
        if parsed.path == "/api/files":
            payload = json.dumps(query_files(self.server.audit_out, parse_qs(parsed.query)), ensure_ascii=False).encode(
                "utf-8"
            )
            self._send(200, "application/json; charset=utf-8", payload)
            return
        if parsed.path == "/api/file":
            self._file_details(parse_qs(parsed.query))
            return
        if parsed.path == "/api/folders":
            self._send_json(200, query_folders(self.server.audit_out, parse_qs(parsed.query)))
            return
        if parsed.path == "/api/browse":
            self._browse(parse_qs(parsed.query))
            return
        if parsed.path.startswith("/thumbnails/"):
            self._thumbnail(parsed.path[len("/thumbnails/") :])
            return
        self._send(404, "text/plain", b"not found")

    def do_POST(self) -> None:
        # Read the whole body before any answer: closing the socket on unread bytes resets it and the
        # reply is lost (WinError 10053).
        length = int(self.headers.get("Content-Length") or "0")
        if length > _MAX_BODY:
            self._send(413, "text/plain", b"request too large")
            return
        self._body = self.rfile.read(length) if length > 0 else b""
        if self._refused():
            return
        # A browser sends JSON to another site only after a CORS preflight, which this server never answers.
        if self.headers.get_content_type() != "application/json":
            self._send(415, "text/plain", b"expected Content-Type: application/json")
            return
        path = urlparse(self.path).path
        if path in {"/api/scan/start", "/api/scan/pause", "/api/scan/continue", "/api/scan/stop"}:
            self._scan(path.rsplit("/", 1)[-1])
            return
        if path == "/api/decide":
            self._decide()
            return
        if path in {"/api/models", "/api/models/check"}:
            self._models(path.endswith("/check"))
            return
        if path == "/api/reports":
            # The scan writes the same report files, so rebuilding waits until it ends.
            if self.server.scan_session.status(self.server.audit_out)["state"] in ("running", "paused"):
                self._send_json(409, {"error": "a scan is running; rebuild the reports after it ends"})
                return
            if not (Path(self.server.audit_out) / "database" / "file_audit.sqlite").is_file():
                self._send(404, "text/plain", b"no scan in the output folder")
                return
            rebuild_reports(self.server.audit_out)
            self._send_json(200, {"rebuilt": True})
            return
        if path in {"/api/export/start", "/api/export/stop"}:
            self._export(path.rsplit("/", 1)[-1])
            return
        self._send(404, "text/plain", b"not found")

    def _export(self, action: str) -> None:
        """Start or stop the one export. A refusal is text/plain, shown on the page as it is."""
        if action == "stop":
            self._send_json(200, self.server.export_job.stop())
            return
        try:
            settings = _export_settings(self._json_object())
            with self.server.job_lock:  # an export and a scan never run together
                status = self._start_export(settings)
        except ExportRequestError as exc:
            self._send(exc.status, "text/plain; charset=utf-8", str(exc).encode("utf-8"))
            return
        except (ValueError, OSError) as exc:  # bad JSON, a destination inside the source, a missing drive
            self._send(400, "text/plain; charset=utf-8", str(exc).encode("utf-8"))
            return
        self._send_json(200, status)

    def _start_export(self, settings: ExportSettings) -> dict:
        out = Path(self.server.audit_out)
        if self.server.scan_session.status(out)["state"] in ("running", "paused"):
            raise ExportRequestError("a scan is running; export after it ends", status=409)
        if not (out / "database" / "file_audit.sqlite").is_file():
            raise ExportRequestError("no scan in the output folder", status=404)  # never create an empty database
        return self.server.export_job.start(out, settings)

    def _export_summary(self) -> None:
        """Files and bytes behind each export choice, for the labels on the page."""
        out = Path(self.server.audit_out)
        if not (out / "database" / "file_audit.sqlite").is_file():
            self._send(404, "text/plain; charset=utf-8", b"no scan in the output folder")  # never create one
            return
        try:
            plans = {select: plan_export(out, select) for select in ("list1", "keep")}
        except ValueError as exc:  # a database without a source root
            self._send(404, "text/plain; charset=utf-8", str(exc).encode("utf-8"))
            return
        summary = {name: {"files": len(plan.files), "bytes": plan.total_bytes} for name, plan in plans.items()}
        self._send_json(200, summary)

    def _refused(self) -> bool:
        """Answer only the page itself; another site, or its DNS name rebound to 127.0.0.1, gets 403."""
        port = self.server.server_address[1]
        own = {f"127.0.0.1:{port}", f"localhost:{port}"}
        host = (self.headers.get("Host") or "").casefold()
        origin = (self.headers.get("Origin") or "").casefold()
        if host in own and (not origin or origin in {f"http://{name}" for name in own}):
            return False
        self._send(403, "text/plain", f"forbidden: open http://{BIND_HOST}:{port}/".encode())
        return True

    def _scan(self, action: str) -> None:
        try:
            if action == "start":
                settings = parse_scan_settings(self._json_object(), default_output=self.server.audit_out)
                with self.server.job_lock:  # an export and a scan never run together
                    if self.server.export_job.status()["state"] in ("running", "stopping"):
                        raise ScanRequestError("an export is running; scan after it ends", status=409)
                    payload = self.server.scan_session.start(settings)
                self.server.audit_out = Path(settings.output)
            elif action == "pause":
                payload = self.server.scan_session.pause()
            elif action == "continue":
                payload = self.server.scan_session.continue_scan()
            elif action == "stop":
                payload = self.server.scan_session.stop()
            else:
                self._send(404, "text/plain", b"not found")
                return
        except ScanRequestError as exc:
            body = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
            self._send(exc.status, "application/json; charset=utf-8", body)
            return
        self._send(200, "application/json; charset=utf-8", json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def _decide(self) -> None:
        """Set or clear the owner's decision: {"paths": [...], "decision": "keep" | "discard" | null, "note": "..."}."""
        try:
            body = self._json_object()
            paths, decision, note = body.get("paths"), body.get("decision"), body.get("note", "")
            if not isinstance(paths, list) or not all(isinstance(item, str) for item in paths):
                raise ScanRequestError("paths must be a list of file paths")
            if "decision" not in body or decision not in ("keep", "discard", None):
                raise ScanRequestError("decision must be 'keep', 'discard' or null")
            if not isinstance(note, str):
                raise ScanRequestError("note must be text")
        except ScanRequestError as exc:
            self._send(400, "text/plain", str(exc).encode("utf-8"))
            return
        database_path = Path(self.server.audit_out) / "database" / "file_audit.sqlite"
        if not database_path.is_file():
            self._send(404, "text/plain", b"no scan in the output folder")  # never create an empty database
            return
        paths = list(dict.fromkeys(paths))
        with Database(database_path) as database:
            changed = database.set_owner_decisions(paths, decision, note)
        body = json.dumps({"changed": changed, "ignored": len(paths) - changed}).encode("utf-8")
        self._send(200, "application/json; charset=utf-8", body)

    def _models(self, check: bool) -> None:
        """The model list, or the probe the scan runs first. The server's own key is used when the form has none."""
        try:
            body = self._json_object()
            config = config_from_rules(
                base_url=str(body.get("base_url") or "").strip() or None,
                api_key=resolve_api_key(str(body.get("api_key") or "").strip() or self.server.scan_session.api_key),
                model_pass1=str(body.get("model") or "").strip() or None,
                model_pass2=str(body.get("model_pass2") or "").strip() or None,
                model_jev=str(body.get("jev_model") or "").strip() or None,
                jev_api_key=str(body.get("jev_api_key") or "").strip() or None,
                timeout=_model_number(body, "timeout", 15, 0.1, 600),
                temperature=_model_number(body, "temperature", None, 0, 2),
                temperature_pass2=_model_number(body, "temperature_pass2", None, 0, 2),
            )
        except ScanRequestError as exc:
            self._send_json(exc.status, {"error": str(exc)})
            return
        try:
            if check:
                if str(body.get("folder_provider") or "").strip().casefold() == "jev":
                    folder_client = JevFolderClient(config)
                    check_jev(config, folder_client)
                    payload = {"ok": True}
                else:
                    check_endpoint(config, attempts=1, client=UrllibChatClient(config))
                    payload = {"ok": True}
            else:
                payload = {"models": list_models(config)}
        except LLMUnreachable as exc:
            if not check:
                self._send_json(502, {"error": str(exc) or "the endpoint did not answer"})
                return
            payload = {"ok": False, "error": str(exc)}
        self._send_json(200, payload)

    def _send_json(self, code: int, payload: dict) -> None:
        self._send(code, "application/json; charset=utf-8", json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def _json_object(self) -> dict:
        raw = self._body
        if not raw.strip():
            return {}
        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ScanRequestError("expected JSON") from exc
        if not isinstance(body, dict):
            raise ScanRequestError("expected a JSON object")
        return body

    def _browse(self, query: dict) -> None:
        try:
            payload = browse_dirs(_one(query, "path"))
        except ValueError as exc:
            body = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
            self._send(400, "application/json; charset=utf-8", body)
            return
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(200, "application/json; charset=utf-8", body)

    def _thumbnail(self, name: str) -> None:
        root = (Path(self.server.audit_out) / "thumbnails").resolve()
        candidate = (root / name).resolve()
        if candidate.parent != root or not candidate.is_file():
            self._send(404, "text/plain", b"not found")
            return
        data = candidate.read_bytes()
        kind = "image/png" if candidate.suffix.casefold() == ".png" else "image/jpeg"
        self._send(200, kind, data)

    def _file_details(self, query: dict[str, list[str]]) -> None:
        """Everything the database holds about one file; the scanned file itself is never opened."""
        path = (query.get("path") or [""])[0]
        db_path = Path(self.server.audit_out) / "database" / "file_audit.sqlite"
        if not path or not db_path.is_file():
            self._send(404, "text/plain", b"not found")
            return
        with Database(db_path) as db:
            rec = db.get_file(path)
            owner = db.owner_decisions().get(path) if rec else None
        if rec is None:
            self._send(404, "text/plain", b"not found")
            return
        payload = json.dumps({"file": dataclasses.asdict(rec), "owner": owner}, ensure_ascii=False)
        self._send(200, "application/json; charset=utf-8", payload.encode("utf-8"))

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


_MAX_LIMIT = 500  # rows per page; a request without `limit` still gets every row (the export reads paths that way)
_MAX_EXTENSIONS = 200


def query_files(out: Path | str, query: dict[str, list[str]]) -> dict:
    """Filter, count and page in SQLite; only the rows on the page are decoded."""
    path = Path(out) / "database" / "file_audit.sqlite"
    offset = max(_int(_one(query, "offset")) or 0, 0)
    limit = _int(_one(query, "limit"))
    if limit is not None and limit < 0:
        limit = 0
    if limit is not None:
        limit = min(limit, _MAX_LIMIT)
    result = {
        "source": "",
        "files": [],
        "total": 0,
        "total_size": 0,
        "offset": offset,
        "limit": limit,
        "counts": {},
        "count_sizes": {},
        "groups": {},
        "group_sizes": {},
        "lists": {"1": 0, "2": 0, "3": 0, "near": 0, "all": 0},
        "list_sizes": {"1": 0, "2": 0, "3": 0, "near": 0, "all": 0},
        "owner_counts": {"keep": 0, "discard": 0, "review_unmarked": 0},
        "extensions": [],
        "marked_count": 0,
        "no_scan": not path.is_file(),
    }
    if result["no_scan"]:
        return result  # opening would leave an empty database in a folder that was never scanned
    database = Database(path)
    database.open()
    try:
        conn = database.conn
        _sql_functions(conn)
        result["source"] = database.get_meta("source_root") or ""
        _fill_page(conn, out, query, result)
    finally:
        database.close()
    return result


def _sql_functions(conn) -> None:
    conn.create_function("casefold", 1, _casefold, deterministic=True)
    conn.create_function("review_group", 3, _sql_review_group, deterministic=True)


_FILES = "coalesce(is_dir, 0) = 0"  # folders have rows in `files` too
_NEAR = "coalesce(json_extract(evidence, '$.near_threshold'), 0) != 0"
# ponytail: the group is worked out in Python for each REVIEW row on every request (about 1 s per 100k REVIEW
# files); store it at decide time if REVIEW lists grow past that.
_GROUP = (
    "CASE WHEN verdict = 'REVIEW' "
    "THEN review_group(subcategory, reasons, json_extract(ai, '$.result.verdict')) ELSE '' END"
)
_OWNED = "FROM files LEFT JOIN owner_decisions USING (path)"
_OWNER_STALE = "(decision IS NOT NULL AND (seen_size IS NOT size OR seen_mtime IS NOT mtime))"
_SORTS = {
    "size": "coalesce(size, 0)",
    "verdict": "casefold(coalesce(verdict, ''))",
    "category": "casefold(coalesce(category, ''))",
    "pool": "casefold(coalesce(pool, ''))",
    "name": "casefold(coalesce(name, ''))",
}


def _fill_page(conn, out: Path | str, query: dict[str, list[str]], result: dict) -> None:
    row = conn.execute(
        f"SELECT count(*), sum(list_ = '1'), sum(list_ = '2'), sum(list_ = '3'), sum({_NEAR}), sum(size), "
        "sum(CASE WHEN list_ = '1' THEN size END), sum(CASE WHEN list_ = '2' THEN size END), "
        f"sum(CASE WHEN list_ = '3' THEN size END), sum(CASE WHEN {_NEAR} THEN size END) FROM files WHERE {_FILES}"
    ).fetchone()
    lists = ("all", "1", "2", "3", "near")
    result["lists"] = dict(zip(lists, (value or 0 for value in row[:5]), strict=True))
    result["list_sizes"] = dict(zip(lists, (value or 0 for value in row[5:]), strict=True))
    # The owner marks count before the owner filter; the verdict and group chips count before theirs.
    where, params = _filters(query, skip=("owner", "verdict", "group"))
    joined = f"{_OWNED} WHERE {' AND '.join(where)}"
    marks = conn.execute(
        f"SELECT sum(decision = 'keep'), sum(decision = 'discard'), sum(verdict = 'REVIEW' AND decision IS NULL) {joined}",
        params,
    ).fetchone()
    result["owner_counts"] = {"keep": marks[0] or 0, "discard": marks[1] or 0, "review_unmarked": marks[2] or 0}
    # What turning "hide reviewed" off would reveal: the marked files under every filter but the owner.
    where, params = _filters(query, skip=("owner",))
    result["marked_count"] = conn.execute(
        f"SELECT count(*) {_OWNED} WHERE {' AND '.join(where)} AND decision IS NOT NULL", params
    ).fetchone()[0]
    where, params = _filters(query, skip=("verdict", "group"))
    verdict = _one(query, "verdict").casefold()
    group_filter = _one(query, "group")
    # One pass: verdict chips (before the verdict filter), group chips (before the group filter), total.
    for found, group, count, size in conn.execute(
        f"SELECT coalesce(verdict, ''), {_GROUP}, count(*), coalesce(sum(size), 0) {_OWNED} "
        f"WHERE {' AND '.join(where)} GROUP BY 1, 2",
        params,
    ):
        result["counts"][found] = result["counts"].get(found, 0) + count
        result["count_sizes"][found] = result["count_sizes"].get(found, 0) + size
        if verdict and found.casefold() != verdict:
            continue
        if group:
            result["groups"][group] = result["groups"].get(group, 0) + count
            result["group_sizes"][group] = result["group_sizes"].get(group, 0) + size
        if not group_filter or group == group_filter:
            result["total"] += count
            result["total_size"] += size
    where, params = _filters(query)
    order = _SORTS.get(_one(query, "sort"), "casefold(coalesce(rel_path, ''))")
    direction = "DESC" if _one(query, "order").casefold() == "desc" else "ASC"
    page = f"{_OWNED} WHERE {' AND '.join(where)} ORDER BY {order} {direction}, path LIMIT ? OFFSET ?"
    paging = [-1 if result["limit"] is None else result["limit"], result["offset"]]
    if _one(query, "paths_only").casefold() not in {"1", "true", "yes"}:
        # The ext filter is left out so the list can offer the other extensions.
        where_ext, params_ext = _filters(query, skip=("ext",))
        result["extensions"] = [
            {"ext": ext, "count": count}
            for ext, count in conn.execute(
                f"SELECT lower(ltrim(ext, '.')) AS e, count(*) AS n {_OWNED} "
                f"WHERE {' AND '.join(where_ext)} AND coalesce(ext, '') NOT IN ('', '.') "
                f"GROUP BY e ORDER BY n DESC, e LIMIT {_MAX_EXTENSIONS}",
                params_ext,
            )
        ]
    if _one(query, "paths_only").casefold() in {"1", "true", "yes"}:
        rows = conn.execute(f"SELECT path, rel_path, size {page}", params + paging)
        result["files"] = [{"path": p, "rel_path": rel, "size": size} for p, rel, size in rows]
        return
    rows = conn.execute(f"SELECT *, {_GROUP} AS grp, decision AS owner, {_OWNER_STALE} AS owner_stale {page}", params + paging)
    result["files"] = [
        _file_row(out, Database._from_row(row), row["grp"], row["owner"] or "", bool(row["owner_stale"])) for row in rows
    ]


def _filters(query: dict[str, list[str]], skip: tuple[str, ...] = ()) -> tuple[list[str], list]:
    """The WHERE clauses and their values for the filters of /api/files and /api/folders, except those in `skip`.

    The clauses read `files` joined with `owner_decisions` (_OWNED).
    """
    query = {key: value for key, value in query.items() if key not in skip}
    where, params = [_FILES], []

    def keep(clause: str, *values) -> None:
        where.append(clause)
        params.extend(values)

    which = _one(query, "list") or "1"
    if which == "near":
        keep(_NEAR)
    elif which != "all":
        keep("list_ = ?", which)
    if category := _one(query, "category").casefold():
        keep("instr(casefold(coalesce(category, '')), ?) > 0", category)
    if pool := _one(query, "pool").casefold():
        keep("casefold(coalesce(pool, '')) = ?", pool)
    if folder := _one(query, "path").casefold():
        keep("(instr(casefold(path), ?) > 0 OR instr(casefold(rel_path), ?) > 0)", folder, folder)
    if under := _one(query, "under").strip("/"):
        # Compared as text: LIKE would read the % and _ in a folder such as 50%_off as wildcards.
        keep("substr(rel_path, 1, ?) = ?", len(under) + 1, under + "/")
    if ext := _one(query, "ext").casefold().lstrip("."):
        keep("lower(ltrim(ext, '.')) = ?", ext)
    if (minimum := _int(_one(query, "min"))) is not None:
        keep("size >= ?", minimum)
    if (maximum := _int(_one(query, "max"))) is not None:
        keep("size <= ?", maximum)
    if text := _one(query, "q").casefold():
        blob = "path || ' ' || rel_path || ' ' || name || ' ' || coalesce(summary, '') || ' ' || coalesce(content_sample, '')"
        keep(f"instr(casefold({blob}), ?) > 0", text)
    owner = _one(query, "owner").casefold()
    if owner in {"keep", "discard"}:
        keep("decision = ?", owner)
    elif owner == "none":
        keep("decision IS NULL")
    if verdict := _one(query, "verdict").casefold():
        keep("casefold(coalesce(verdict, '')) = ?", verdict)
    if group := _one(query, "group"):
        keep(f"({_GROUP}) = ?", group)
    return where, params


def query_folders(out: Path | str, query: dict[str, list[str]]) -> dict:
    """Totals per child folder of `parent` and for the files directly in it, under the /api/files filters."""
    path = Path(out) / "database" / "file_audit.sqlite"
    parent = _one(query, "parent").strip("/")
    result = {"parent": parent, "folders": [], "here": {"files": 0, "size": 0}, "no_scan": not path.is_file()}
    if result["no_scan"]:
        return result  # as in query_files: never leave an empty database behind
    prefix = parent + "/" if parent else ""
    where, params = _filters(query)
    if prefix:
        where.append("substr(rel_path, 1, ?) = ?")
        params += [len(prefix), prefix]
    rest = f"substr(rel_path, {len(prefix) + 1})"  # the path below `parent`; the start is a number from len()
    inside = f"{_OWNED} WHERE {' AND '.join(where)}"
    with Database(path) as database:
        _sql_functions(database.conn)
        rows = database.conn.execute(
            f"SELECT substr({rest}, 1, instr({rest}, '/') - 1) AS child, count(*), sum(size), "
            "sum(verdict = 'KEEP'), sum(verdict = 'REVIEW'), sum(verdict = 'DELETE'), "
            f"sum(decision = 'keep'), sum(decision = 'discard') {inside} AND instr({rest}, '/') > 0 "
            "GROUP BY child ORDER BY sum(size) DESC, child",
            params,
        ).fetchall()
        here = database.conn.execute(f"SELECT count(*), sum(size) {inside} AND instr({rest}, '/') = 0", params).fetchone()
    result["folders"] = [
        {
            "name": child,
            "path": prefix + child,
            "files": files,
            "size": size or 0,
            "counts": {"KEEP": kept or 0, "REVIEW": review or 0, "DELETE": delete or 0},
            "owner_counts": {"keep": marked or 0, "discard": discarded or 0},
        }
        for child, files, size, kept, review, delete, marked, discarded in rows
    ]
    result["here"] = {"files": here[0], "size": here[1] or 0}
    return result


def _file_row(out: Path | str, rec, group: str, owner: str = "", owner_stale: bool = False) -> dict:
    blocked = bool(_last_starting(rec.reasons or [], _BLOCKED))
    return {
        "path": rec.path,
        "rel_path": rec.rel_path,
        "name": rec.name,
        "ext": rec.ext,
        "size": rec.size,
        "verdict": rec.verdict,
        "category": rec.category,
        "pool": rec.pool,
        "list_": rec.list_,
        "confidence": rec.confidence,
        "summary": rec.summary,
        "content_sample": (rec.content_sample or "")[:500],
        "thumbnail": _thumbnail_url(out, rec.path),
        "group": group,
        "why": "; ".join(rec.reasons or [])[:400],
        # A REVIEW whose confidence belongs to the blocked delete proposal, not to the REVIEW.
        "demoted": bool((rec.evidence or {}).get("demoted_from_list_2")) or blocked,
        "owner": owner,  # "keep", "discard" (shown as "not needed") or ""
        "owner_stale": owner_stale,  # the file changed after the owner decided
    }


def _casefold(value):
    return value.casefold() if isinstance(value, str) else value


def _sql_review_group(subcategory, reasons, ai_verdict) -> str:
    return _group_of(subcategory, json.loads(reasons) if reasons else [], ai_verdict)


_BLOCKED = "safety rules blocked List 2: "


def _last_starting(reasons: list[str], prefix: str) -> str:
    """Notes such as "kept copy: ..." may follow the safety block, so look at every reason."""
    return next((reason for reason in reversed(reasons) if reason.startswith(prefix)), "")
_DETAIL = re.compile(r"\s*\([^)]*\)")


def _group_of(subcategory, reasons: list[str], ai_verdict) -> str:
    """Why a REVIEW file needs a person, worded the same for every file of that kind.

    Reasons carry file-specific details (a folder description, a project name); the
    group drops them so the page can count and select a whole kind at once.
    """
    blocked = _last_starting(reasons, _BLOCKED)
    if blocked:
        return "blocked: " + _DETAIL.sub("", blocked[len(_BLOCKED) :])
    old = _last_starting(reasons, "file is older than")
    if old:
        return old.split(" — ")[0]
    if subcategory == "REVIEW_DUPLICATE":
        return "duplicate of a file kept for review"
    if ai_verdict == "REVIEW":
        return "model unsure"
    first = reasons[0] if reasons else "no reason recorded"
    return _DETAIL.sub("", first).split(" — ")[0].strip()


def browse_dirs(raw: str) -> dict:
    """List child directories only. An empty path lists drives. A file is refused."""
    text = (raw or "").strip().strip('"')
    if not text:
        return {
            "path": "",
            "parent": None,
            "dirs": [{"name": name, "path": name} for name in _drive_roots()],
            "truncated": False,
        }
    if len(text) == 2 and text[1] == ":" and text[0].isalpha():
        text += "\\"
    folder = Path(text)
    if not folder.is_dir():
        raise ValueError("not a directory")
    parent = None if folder.parent == folder else str(folder.parent)
    dirs = []
    truncated = False
    try:
        children = sorted(folder.iterdir(), key=lambda item: item.name.casefold())
    except OSError as exc:
        return {"path": str(folder), "parent": parent, "dirs": [], "truncated": False, "error": str(exc)}
    for child in children:
        if len(dirs) >= 400:
            truncated = True
            break
        try:
            if child.is_symlink() or not child.is_dir():
                continue
        except OSError:
            continue
        dirs.append({"name": child.name, "path": str(child)})
    return {"path": str(folder), "parent": parent, "dirs": dirs, "truncated": truncated}


def _drive_roots() -> list[str]:
    if os.name == "nt" and hasattr(os, "listdrives"):
        return [root for root in os.listdrives() if os.path.isdir(root)]
    if os.name == "nt":
        return [f"{letter}:\\" for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ" if os.path.isdir(f"{letter}:\\")]
    return ["/"]


def make_server(
    out: Path | str, port: int, *, scan_runner=None, preset: dict | None = None, api_key: str | None = None
) -> ThreadingHTTPServer:
    """`preset` holds scan settings from the command line for the page's form; `api_key` never reaches the page."""
    server = ThreadingHTTPServer((BIND_HOST, port), AuditHandler)
    server.audit_out = Path(out)
    server.preset = dict(preset or {})
    server.preset_api_key = bool(api_key)
    server.scan_session = ScanSession(runner=scan_runner, api_key=api_key)
    server.export_job = ExportJob()
    server.job_lock = threading.Lock()  # held while a scan or an export starts
    return server


DEFAULT_PORT = 8765
_SPARE_PORTS = 10  # 8766-8775 when no --port is given and 8765 is taken


def _bind(out: Path | str, port: int | None, **kwargs) -> ThreadingHTTPServer:
    """A chosen port that is taken is an error with a hint; no port means the first free one."""
    if port is not None:
        try:
            return make_server(out, port, **kwargs)
        except OSError as exc:
            raise OSError(
                f"cannot listen on {BIND_HOST}:{port} ({exc.strerror or exc}); "
                "another program may be using it, so choose another --port"
            ) from exc
    last: OSError | None = None
    for candidate in range(DEFAULT_PORT, DEFAULT_PORT + _SPARE_PORTS + 1):
        try:
            return make_server(out, candidate, **kwargs)
        except OSError as exc:
            last = exc
    raise OSError(
        f"ports {DEFAULT_PORT}-{DEFAULT_PORT + _SPARE_PORTS} on {BIND_HOST} are all taken "
        f"({last.strerror or last}); choose one with --port"
    ) from last


def serve_ui(
    out: Path | str,
    port: int | None = None,
    *,
    open_browser: bool = True,
    preset: dict | None = None,
    api_key: str | None = None,
) -> None:
    """Serve the local page until Ctrl+C. Listens on 127.0.0.1 only."""
    server = _bind(out, port, preset=preset, api_key=api_key)
    bound = server.server_address[1]
    url = f"http://{BIND_HOST}:{bound}/"
    moved = f" (port {DEFAULT_PORT} is taken)" if port is None and bound != DEFAULT_PORT else ""
    print(f"Partition Auditor at {url}{moved}")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.scan_session.shutdown()
        if server.export_job.status()["state"] in ("running", "stopping"):
            print("Stopping the export...", flush=True)
            server.export_job.stop()
            server.export_job.wait()  # a folder export ends after its file, a stopped archive is removed
        server.server_close()


def _thumbnail_url(out: Path | str, path: str) -> str | None:
    import hashlib

    name = hashlib.sha256(path.encode("utf-8")).hexdigest()[:16] + ".jpg"
    candidate = Path(out) / "thumbnails" / name
    if candidate.is_file():
        return "/thumbnails/" + name
    return None


def _one(query: dict[str, list[str]], key: str) -> str:
    values = query.get(key) or [""]
    return str(values[0] or "")


def _int(value: str) -> int | None:
    if value == "":
        return None
    try:
        return int(value)
    except ValueError:
        return None
