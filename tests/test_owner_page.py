"""The owner's marks on the review page: controls, keyboard keys, and one round trip."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from partition_auditor.ui import _PAGE, make_server, query_files
from tests.test_owner_decisions import _scanned
from tests.test_scan_ui import _request, _served


def test_page_has_the_owner_controls():
    for needle in (
        'id="owner"',
        'id="mark-keep"',
        'id="mark-discard"',
        'id="mark-clear"',
        'id="owner-counts"',
        'id="details-owner-actions"',
        "/api/decide",
        "owner_stale",
        "owner_counts",
    ):
        assert needle in _PAGE, needle
    assert _PAGE.index('id="owner-counts"') < _PAGE.index('id="verdict-counts"')
    assert _PAGE.index('id="mark-keep"') > _PAGE.index('id="none"')


def test_page_handles_the_keys():
    for needle in ('{k: "keep", n: "discard", u: null}', '"j"', '"ArrowDown"', '"ArrowUp"', '" "', '"Enter"', 'tabIndex = 0'):
        assert needle in _PAGE, needle
    assert "openDetails(" in _PAGE


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_page_script_is_valid_javascript(tmp_path: Path):
    start = _PAGE.index("<script>") + len("<script>")
    script = tmp_path / "page.js"
    script.write_text(_PAGE[start : _PAGE.index("</script>", start)], encoding="utf-8")
    done = subprocess.run(["node", "--check", str(script)], check=False, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def test_owner_round_trip_through_decide_and_files(tmp_path: Path):
    _source, output, path = _scanned(tmp_path)
    with _served(make_server(output, 0)) as server:
        code, answer = _request(server, "POST", "/api/decide", {"paths": [path], "decision": "discard"})
        assert (code, answer) == (200, {"changed": 1, "ignored": 0})
        code, page = _request(server, "GET", "/api/files?list=all&owner=discard")
        assert [row["path"] for row in page["files"]] == [path]
        assert page["files"][0]["owner"] == "discard"
        assert page["owner_counts"] == {"keep": 0, "discard": 1, "review_unmarked": 0}
        _request(server, "POST", "/api/decide", {"paths": [path], "decision": None})
    assert query_files(output, {"list": ["all"], "owner": ["none"]})["files"][0]["owner"] == ""
