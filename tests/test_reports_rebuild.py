"""Rebuilding the reports from the database, with the owner's decisions."""

from __future__ import annotations

import csv
from pathlib import Path

from partition_auditor.cli import main
from partition_auditor.db import Database
from partition_auditor.ui import make_server
from tests.test_owner_decisions import _scanned
from tests.test_scan_ui import _Gate, _request, _served, _settings


def _csv_rows(output: Path) -> list[dict]:
    return list(csv.DictReader((output / "files.csv").open(encoding="utf-8-sig")))


def test_rebuilt_reports_carry_the_owner_decisions(tmp_path: Path):
    _source, output, path = _scanned(tmp_path)
    with Database(output / "database" / "file_audit.sqlite") as db:
        db.set_owner_decisions([path], "keep")
    assert main(["report", "--out", str(output)]) == 0
    rows = _csv_rows(output)
    assert {row["owner_decision"] for row in rows if row["path"] == path} == {"keep"}
    assert "Owner: keep" in (output / "keep_review.md").read_text(encoding="utf-8")
    assert "Marked by the owner" in (output / "report.md").read_text(encoding="utf-8")


def test_a_discard_decision_reads_not_needed_and_report_needs_a_scan(tmp_path: Path, capsys):
    _source, output, path = _scanned(tmp_path)
    with Database(output / "database" / "file_audit.sqlite") as db:
        db.set_owner_decisions([path], "discard")
    assert main(["report", "--out", str(output)]) == 0
    assert "Owner: not needed" in (output / "keep_review.md").read_text(encoding="utf-8")
    assert main(["report", "--out", str(tmp_path / "nothing")]) == 2
    assert not (tmp_path / "nothing").exists()
    assert "no scan" in capsys.readouterr().err


def test_the_reports_endpoint_rebuilds_and_refuses_during_a_scan(tmp_path: Path):
    source, output, path = _scanned(tmp_path)
    with Database(output / "database" / "file_audit.sqlite") as db:
        db.set_owner_decisions([path], "keep")
    gate = _Gate()
    with _served(make_server(output, 0, scan_runner=gate.runner)) as server:
        code, answer = _request(server, "POST", "/api/reports", {})
        assert (code, answer) == (200, {"rebuilt": True})
        assert "Owner: keep" in (output / "keep_review.md").read_text(encoding="utf-8")
        code, _ = _request(server, "POST", "/api/reports", {}, headers={"Origin": "http://evil.example"})
        assert code == 403
        assert _request(server, "POST", "/api/scan/start", _settings(source, output, resume=False))[0] == 200
        assert gate.first.wait(5)
        code, answer = _request(server, "POST", "/api/reports", {})
        assert code == 409
        assert "scan" in answer["error"]
        assert _request(server, "POST", "/api/scan/stop", {})[0] == 200


def test_the_reports_endpoint_without_a_scan_is_404(tmp_path: Path):
    with _served(make_server(tmp_path / "audit", 0)) as server:
        assert _request(server, "POST", "/api/reports", {})[0] == 404
