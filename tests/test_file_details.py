"""The file details dialog: everything the scan knows about one file, from the database only."""

from __future__ import annotations

import urllib.parse
from pathlib import Path

from partition_auditor.controller import run_scan
from partition_auditor.db import Database
from partition_auditor.ui import make_server
from tests.test_scan_ui import _request, _served


def _scanned(tmp_path: Path) -> tuple[Path, Path, str]:
    source = tmp_path / "part"
    (source / "Users" / "Jan").mkdir(parents=True)
    note = source / "Users" / "Jan" / "umowa.txt"
    note.write_text("Umowa najmu", encoding="utf-8")
    output = tmp_path / "audit"
    run_scan(source, output, enable_ai=False)
    return source, output, str(note.resolve())


def test_file_details_come_from_the_database_only(tmp_path: Path):
    source, output, path = _scanned(tmp_path)
    with _served(make_server(output, 0)) as server:
        code, answer = _request(server, "GET", "/api/file?path=" + urllib.parse.quote(path))
        assert code == 200
        assert answer["file"]["path"] == path
        assert isinstance(answer["file"]["reasons"], list)
        assert isinstance(answer["file"]["evidence"], dict)
        assert answer["owner"] is None
        code, _ = _request(server, "GET", "/api/file?path=" + urllib.parse.quote(str(source / "not-scanned.txt")))
        assert code == 404
        code, _ = _request(server, "GET", "/api/file")
        assert code == 404


def test_file_details_include_the_owner_decision(tmp_path: Path):
    _source, output, path = _scanned(tmp_path)
    with Database(output / "database" / "file_audit.sqlite") as db:
        db.set_owner_decisions([path], "keep", note="umowa")
    with _served(make_server(output, 0)) as server:
        _code, answer = _request(server, "GET", "/api/file?path=" + urllib.parse.quote(path))
        assert answer["owner"]["decision"] == "keep"
        assert answer["owner"]["note"] == "umowa"


def test_the_page_has_the_details_dialog(tmp_path: Path):
    _source, output, _path = _scanned(tmp_path)
    with _served(make_server(output, 0)) as server:
        _code, page = _request(server, "GET", "/")
        assert 'id="details"' in page
        assert 'id="details-owner-actions"' in page
