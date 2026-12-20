"""The owner's keep / not-needed decisions: stored per file, listed, and kept across rescans."""

from __future__ import annotations

from pathlib import Path

from partition_auditor.controller import run_scan
from partition_auditor.db import Database
from partition_auditor.ui import make_server, query_files
from tests.test_scan_ui import _request, _served


def _scanned(tmp_path: Path) -> tuple[Path, Path, str]:
    source = tmp_path / "part"
    (source / "Users" / "Jan").mkdir(parents=True)
    note = source / "Users" / "Jan" / "umowa.txt"
    note.write_text("Umowa najmu", encoding="utf-8")
    output = tmp_path / "audit"
    run_scan(source, output, enable_ai=False)
    return source, output, str(note.resolve())


def test_owner_marks_are_set_cleared_and_listed(tmp_path: Path):
    _source, output, path = _scanned(tmp_path)
    with _served(make_server(output, 0)) as server:
        code, answer = _request(server, "POST", "/api/decide", {"paths": [path, "D:\\elsewhere.txt"], "decision": "keep"})
        assert (code, answer) == (200, {"changed": 1, "ignored": 1})
        code, page = _request(server, "GET", "/api/files?list=all&owner=keep")
        assert [row["path"] for row in page["files"]] == [path]
        assert (page["files"][0]["owner"], page["files"][0]["owner_stale"]) == ("keep", False)
        assert page["owner_counts"] == {"keep": 1, "discard": 0, "review_unmarked": 0}
        code, _ = _request(server, "POST", "/api/decide", {"paths": [path], "decision": "maybe"})
        assert code == 400
        code, _ = _request(
            server, "POST", "/api/decide", {"paths": [path], "decision": "keep"}, headers={"Origin": "http://evil.example"}
        )
        assert code == 403
        code, answer = _request(server, "POST", "/api/decide", {"paths": [path], "decision": None})
        assert answer == {"changed": 1, "ignored": 0}
        code, page = _request(server, "GET", "/api/files?list=all&owner=none")
        assert path in [row["path"] for row in page["files"]]


def test_owner_marks_survive_a_rescan_and_flag_a_changed_file(tmp_path: Path):
    source, output, path = _scanned(tmp_path)
    with Database(output / "database" / "file_audit.sqlite") as db:
        assert db.set_owner_decisions([path], "keep", note="umowa") == 1
    run_scan(source, output, enable_ai=False, resume=False)
    row = query_files(output, {"list": ["all"], "owner": ["keep"]})["files"][0]
    assert (row["owner"], row["owner_stale"]) == ("keep", False)
    Path(path).write_text("Umowa najmu, aneks", encoding="utf-8")
    run_scan(source, output, enable_ai=False, resume=False)
    row = query_files(output, {"list": ["all"], "owner": ["keep"]})["files"][0]
    assert (row["owner"], row["owner_stale"]) == ("keep", True)


def test_review_files_left_without_a_mark_are_counted(tmp_path: Path):
    _source, output, path = _scanned(tmp_path)
    with Database(output / "database" / "file_audit.sqlite") as db:
        rec = db.get_file(path)
        rec.verdict = "REVIEW"
        db.upsert_file(rec)
    assert query_files(output, {"list": ["all"], "verdict": ["KEEP"]})["owner_counts"]["review_unmarked"] == 1
    with Database(output / "database" / "file_audit.sqlite") as db:
        db.set_owner_decisions([path], "discard")
    assert query_files(output, {"list": ["all"]})["owner_counts"] == {"keep": 0, "discard": 1, "review_unmarked": 0}
