"""The export card: start, stop and watch an export from the page. An export never runs beside a scan."""

from __future__ import annotations

import re
import threading
import time
from pathlib import Path

from partition_auditor import copy_keep
from partition_auditor.ui import _PAGE, make_server
from tests.fs_snapshot import content_snapshot, metadata_snapshot
from tests.test_export import _audit
from tests.test_scan_ui import _Gate, _request, _served, _settings, _wait_terminal


def _wait_export(server, timeout: float = 30) -> dict:
    deadline = time.monotonic() + timeout
    while True:
        code, status = _request(server, "GET", "/api/export/status")
        assert code == 200
        if status["state"] not in {"running", "stopping"} or time.monotonic() > deadline:
            return status
        time.sleep(0.05)


def _bytes(*names: str) -> int:
    return sum(len(name.encode()) for name in names)  # each file of the audit holds its own name


def test_the_page_runs_an_export_in_the_background(tmp_path: Path):
    source, output = _audit(tmp_path)
    before = (metadata_snapshot(source), content_snapshot(source))
    picked = str((source / "Users" / "Jan" / "cache.tmp").resolve())
    with _served(make_server(output, 0)) as server:
        assert _request(server, "GET", "/api/export/status")[1]["state"] == "idle"
        body = {"select": "list1", "format": "folder", "destination": str(tmp_path / "rescue")}
        code, status = _request(server, "POST", "/api/export/start", body)
        assert (code, status["files_total"]) == (200, 3)
        assert status["bytes_total"] == _bytes("faktura.pdf", "umowa.txt", "zdjecie.jpg")
        status = _wait_export(server)
        assert (status["state"], status["copied"], status["failed"]) == ("finished", 3, 0)
        body = {"select": "paths", "paths": [picked], "format": "folder", "destination": str(tmp_path / "picked")}
        assert _request(server, "POST", "/api/export/start", body)[0] == 200
        status = _wait_export(server)
        assert (status["state"], status["copied"], status["files_total"]) == ("finished", 1, 1)
    assert (tmp_path / "rescue" / "Users" / "Jan" / "umowa.txt").read_bytes() == b"umowa.txt"
    assert (tmp_path / "picked" / "Users" / "Jan" / "cache.tmp").read_bytes() == b"cache.tmp"
    assert not (tmp_path / "picked" / "Users" / "Jan" / "umowa.txt").exists()
    assert (metadata_snapshot(source), content_snapshot(source)) == before


def test_a_bad_or_foreign_export_request_is_refused(tmp_path: Path):
    source, output = _audit(tmp_path)
    before = (metadata_snapshot(source), content_snapshot(source))
    rescue = str(tmp_path / "rescue")
    with _served(make_server(output, 0)) as server:

        def start(body, **kwargs):
            return _request(server, "POST", "/api/export/start", body, **kwargs)

        # There is no default selection: the owner says which files every time.
        assert start({"format": "folder", "destination": rescue}) == (400, "select must be list1, keep or paths")
        assert start({"select": "everything", "destination": rescue})[0] == 400
        assert start({"select": "paths", "destination": rescue}) == (400, "select at least one file")
        assert start({"select": "paths", "paths": "D:/x.txt", "destination": rescue})[0] == 400
        zipped = {"select": "list1", "format": "zip", "destination": rescue}
        assert start(zipped) == (400, "format must be folder or 7z")
        assert start({"select": "list1", "destination": "  "}) == (400, "choose a destination")
        assert start({"select": "list1", "destination": 5}) == (400, "destination must be text")
        assert start([1])[0] == 400
        code, message = start({"select": "list1", "destination": str(source / "rescue")})
        assert code == 400 and "inside" in message
        assert start({"select": "list1", "destination": rescue}, headers={"Origin": "http://evil.example"})[0] == 403
        assert start({"select": "list1", "destination": rescue}, headers={"Content-Type": "text/plain"})[0] == 415
        assert _request(server, "POST", "/api/copy", {"destination": rescue, "paths": []})[0] == 404
        assert _request(server, "GET", "/api/export/status")[1]["state"] == "idle"
    assert not (tmp_path / "rescue").exists()
    assert not (source / "rescue").exists()
    assert (metadata_snapshot(source), content_snapshot(source)) == before


def test_without_a_scan_there_is_nothing_to_export_and_no_database_is_made(tmp_path: Path):
    empty = tmp_path / "no-scan-here"
    empty.mkdir()
    with _served(make_server(empty, 0)) as server:
        body = {"select": "list1", "format": "folder", "destination": str(tmp_path / "rescue")}
        assert _request(server, "POST", "/api/export/start", body) == (404, "no scan in the output folder")
        assert _request(server, "GET", "/api/export/summary") == (404, "no scan in the output folder")
        assert _request(server, "POST", "/api/export/stop", {})[1]["state"] == "idle"
    assert list(empty.iterdir()) == []
    assert not (tmp_path / "rescue").exists()


def test_the_summary_counts_each_choice_and_follows_the_marks(tmp_path: Path):
    source, output = _audit(tmp_path)
    folder = source / "Users" / "Jan"
    with _served(make_server(output, 0)) as server:
        assert _request(server, "GET", "/api/export/summary") == (
            200,
            {
                "list1": {"files": 3, "bytes": _bytes("faktura.pdf", "umowa.txt", "zdjecie.jpg")},
                "keep": {"files": 2, "bytes": _bytes("faktura.pdf", "umowa.txt")},
            },
        )
        for name, decision in (("zdjecie.jpg", "discard"), ("cache.tmp", "keep")):
            body = {"paths": [str((folder / name).resolve())], "decision": decision}
            assert _request(server, "POST", "/api/decide", body)[0] == 200
        marked = {"files": 3, "bytes": _bytes("cache.tmp", "faktura.pdf", "umowa.txt")}
        assert _request(server, "GET", "/api/export/summary") == (200, {"list1": marked, "keep": marked})


def test_no_export_starts_while_a_scan_runs(tmp_path: Path):
    _source, output = _audit(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    (other / "a.txt").write_text("a", encoding="utf-8")
    gate = _Gate()
    body = {"select": "list1", "format": "folder", "destination": str(tmp_path / "rescue")}
    with _served(make_server(output, 0, scan_runner=gate.runner)) as server:
        assert _request(server, "POST", "/api/scan/start", _settings(other, tmp_path / "audit2"))[0] == 200
        assert gate.first.wait(5)
        assert _request(server, "POST", "/api/export/start", body) == (409, "a scan is running; export after it ends")
        assert _request(server, "POST", "/api/scan/pause", {})[1]["state"] == "paused"
        assert _request(server, "POST", "/api/export/start", body)[0] == 409
        assert _request(server, "POST", "/api/scan/stop", {})[0] == 200
    assert not (tmp_path / "rescue").exists()


def test_no_scan_starts_while_an_export_runs_or_stops(tmp_path: Path, monkeypatch):
    source, output = _audit(tmp_path)
    before = (metadata_snapshot(source), content_snapshot(source))
    release = threading.Event()
    real = copy_keep._copy_one

    def held(database, destination, path):
        release.wait(10)
        return real(database, destination, path)

    monkeypatch.setattr("partition_auditor.export._copy_one", held)
    calls: list = []
    body = {"select": "list1", "format": "folder", "destination": str(tmp_path / "rescue")}
    scan = _settings(source, tmp_path / "audit2")
    with _served(make_server(output, 0, scan_runner=lambda *args, **kwargs: calls.append(args))) as server:
        code, status = _request(server, "POST", "/api/export/start", body)
        assert (code, status["state"]) == (200, "running")
        assert _request(server, "POST", "/api/export/start", body) == (409, "an export is already running")
        code, refused = _request(server, "POST", "/api/scan/start", scan)
        assert (code, refused["error"]) == (409, "an export is running; scan after it ends")
        code, status = _request(server, "POST", "/api/export/stop", {})
        assert (code, status["state"]) == (200, "stopping")
        assert _request(server, "POST", "/api/scan/start", scan)[0] == 409
        release.set()
        status = _wait_export(server)
        assert (status["state"], status["copied"]) == ("stopped", 1)
        assert _request(server, "POST", "/api/scan/start", scan)[0] == 200
        _wait_terminal(server)
    assert len(calls) == 1
    assert (metadata_snapshot(source), content_snapshot(source)) == before


def test_the_export_card_starts_with_nothing_chosen():
    radios = re.findall(r'<input[^>]*name="export-select"[^>]*>', _PAGE)
    assert sorted(re.search(r'value="(\w+)"', radio).group(1) for radio in radios) == ["keep", "list1", "paths"]
    assert not any(re.search(r"\bchecked\b", radio) for radio in radios)  # the owner chooses every time
    for needle in (
        'id="export-select"',
        'id="export-format"',
        'id="dest"',
        'id="export-level"',
        'id="export-volume"',
        'id="export-stop"',
        'id="export-bar"',
        'id="export-result"',
        "List 1 without “not needed”",
        "KEEP only",
        "Selected files",
        "/api/export/start",
        "/api/export/stop",
        "/api/export/status",
        "/api/export/summary",
    ):
        assert needle in _PAGE, needle
    assert re.search(r'<button id="export-start"[^>]*\bdisabled\b', _PAGE)
    for gone in ('id="copy"', 'id="copy-meter"', 'id="copy-failures"', "/api/copy", "Copy selected"):
        assert gone not in _PAGE, gone
    stored = _PAGE[_PAGE.index("function remember() {") : _PAGE.index("function showTab(")]
    assert "export-select" not in stored  # the choice is never remembered
