"""Browser controls for starting, pausing, stopping and watching a scan."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from pathlib import Path

import pytest

from partition_auditor.controller import run_scan
from partition_auditor.db import Database
from partition_auditor.ntfs import PosixMetadataCollector
from partition_auditor.scan_session import ScanSession, ScanSettings
from partition_auditor.scanner import open_read_only
from partition_auditor.ui import BIND_HOST, browse_dirs, make_server, query_files
from tests.fs_snapshot import content_snapshot, metadata_snapshot

SECRET = "super-secret-scan-key"


class _Gate:
    """Block inside the first file read until the UI pauses or stops the scan."""

    def __init__(self) -> None:
        self.opened: list[str] = []
        self.first = threading.Event()
        self.seen: dict = {}
        self._lock = threading.Lock()
        self._arm = True

    def runner(self, source, output, **kwargs):
        self.seen = dict(kwargs)
        control = kwargs["control"]

        def opener(path: str):
            with self._lock:
                self.opened.append(os.path.basename(path))
                arm = self._arm
                if arm:
                    self._arm = False
            if arm:
                self.first.set()
                deadline = time.monotonic() + 10
                while not (control.pause_requested() or control.stop_requested()):
                    if time.monotonic() > deadline:
                        raise TimeoutError("scan was not paused or stopped")
                    time.sleep(0.01)
            return open_read_only(path)

        kwargs["open_binary"] = opener
        return run_scan(source, output, **kwargs)


@contextmanager
def _served(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def _request(server, method: str, path: str, body: dict | None = None, timeout: float = 30):
    url = f"http://{BIND_HOST}:{server.server_address[1]}{path}"
    data = None if body is None else json.dumps(body).encode("utf-8")
    headers = {"Content-Type": "application/json"} if data is not None else {}
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
            return response.status, _decode(raw)
    except urllib.error.HTTPError as exc:
        return exc.code, _decode(exc.read())


def _decode(raw: bytes):
    text = raw.decode("utf-8")
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text


def _wait_terminal(server, timeout: float = 30) -> dict:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        code, payload = _request(server, "GET", "/api/scan")
        assert code == 200
        last = payload
        if payload["state"] in {"finished", "failed", "stopped"}:
            return payload
        time.sleep(0.05)
    pytest.fail(f"timed out waiting for the scan to finish: {last}")


def _wait_state(server, state: str, timeout: float = 30) -> dict:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        code, payload = _request(server, "GET", "/api/scan")
        assert code == 200
        last = payload
        if payload["state"] == state:
            return payload
        if payload["state"] in {"failed", "stopped", "finished"}:
            pytest.fail(f"scan reached {payload['state']}: {payload}")
        time.sleep(0.05)
    pytest.fail(f"timed out waiting for {state}: {last}")


def _tree(tmp_path: Path) -> tuple[Path, Path]:
    source = tmp_path / "part"
    source.mkdir()
    for name in ("a.txt", "b.txt", "c.txt"):
        (source / name).write_text(name, encoding="utf-8")
    return source, tmp_path / "audit"


def _settings(source: Path, output: Path, **overrides) -> dict:
    body = {
        "source": str(source),
        "output": str(output),
        "sha256": "lists",
        "resume": True,
        "no_ai": True,
        "base_url": "http://127.0.0.1:9/v1",
        "model": "custom-a",
        "model_pass2": "custom-b",
        "api_key": SECRET,
        "batch_size": 7,
        "timeout": 5,
    }
    body.update(overrides)
    return body


def test_a_page_scan_prints_phases_on_stderr(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    source = tmp_path / "part"
    source.mkdir()
    (source / "keep.txt").write_text("keep", encoding="utf-8")
    output = tmp_path / "audit"
    session = ScanSession()
    session.start(
        ScanSettings(
            source=str(source),
            output=str(output),
            sha256="lists",
            resume=False,
            no_ai=True,
            base_url="http://127.0.0.1:9/v1",
            model=None,
            model_pass2=None,
            api_key=None,
            batch_size=20,
            timeout=1,
            io_workers=1,
        )
    )
    assert session._thread is not None
    session._thread.join(timeout=60)
    err = capsys.readouterr().err
    assert "phase walk" in err
    assert "scan complete" in err


def test_scan_page_stays_on_localhost_and_keeps_the_copy_controls(tmp_path: Path):
    output = tmp_path / "audit"
    server = make_server(output, 0)
    try:
        host, _port = server.server_address
        assert host == BIND_HOST == "127.0.0.1"
    finally:
        server.server_close()
    server = make_server(output, 0)
    with _served(server):
        code, page = _request(server, "GET", "/")
        assert code == 200
        assert "scan-start" in page
        assert "scan-pause" in page
        assert "scan-continue" in page
        assert "scan-stop" in page
        assert "Copy selected" in page
        assert 'querySelectorAll(".file, .folder")' in page
        assert 'querySelectorAll("input[type=checkbox]")' not in page
        code, payload = _request(server, "GET", "/api/scan")
        assert code == 200
        assert payload["state"] == "idle"
        assert payload["phase"] is None
        assert payload["files_processed"] == 0
        assert payload["errors"] == 0
        assert payload["error"] is None
        assert payload["output"] == str(output)
        assert "api_key" not in payload
        assert payload["settings"]["sha256"] == "lists"
        assert payload["settings"]["resume"] is True
        assert payload["settings"]["no_ai"] is False
        for action in ("pause", "continue", "stop"):
            status, body = _request(server, "POST", f"/api/scan/{action}", {})
            assert status == 409
            assert "error" in body


def test_bad_settings_do_not_touch_the_source(tmp_path: Path):
    source, output = _tree(tmp_path)
    before_meta = metadata_snapshot(source)
    before_content = content_snapshot(source)
    server = make_server(tmp_path / "other", 0)
    with _served(server):
        status, body = _request(server, "POST", "/api/scan/start", _settings(source, source / "audit"))
        assert status == 400
        assert "inside" in body["error"].lower()
        status, body = _request(server, "POST", "/api/scan/start", _settings(tmp_path / "missing", output))
        assert status == 400
        status, body = _request(
            server, "POST", "/api/scan/start", _settings(source, output, sha256="everything")
        )
        assert status == 400
        status, body = _request(server, "POST", "/api/scan/start", _settings(source, output, batch_size=0))
        assert status == 400
        status, body = _request(server, "POST", "/api/scan/start", _settings(source, output, timeout=-1))
        assert status == 400
        status, body = _request(server, "POST", "/api/scan/start", {"output": str(output)})
        assert status == 400
    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content
    assert not (source / "audit").exists()
    assert not (output / "database").exists()


def test_pause_continue_and_a_second_start_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    source, output = _tree(tmp_path)
    before_meta = metadata_snapshot(source)
    before_content = content_snapshot(source)
    gate = _Gate()
    server = make_server(output, 0, scan_runner=gate.runner)
    with _served(server):
        status, body = _request(server, "POST", "/api/scan/start", _settings(source, output))
        assert status == 200
        assert body["state"] == "running"
        assert gate.first.wait(5)
        status, _refused = _request(server, "POST", "/api/scan/start", _settings(source, output))
        assert status == 409
        status, paused = _request(server, "POST", "/api/scan/pause", {})
        assert status == 200
        assert paused["state"] == "paused"
        assert paused["phase"] == "inventory"
        assert paused["files_processed"] == 1
        assert paused["errors"] == 0
        assert len(gate.opened) == 1
        assert "api_key" not in json.dumps(paused)
        assert paused["settings"]["model"] == "custom-a"
        assert paused["settings"]["model_pass2"] == "custom-b"
        assert paused["settings"]["batch_size"] == 7
        assert paused["settings"]["timeout"] == 5
        assert paused["settings"]["base_url"] == "http://127.0.0.1:9/v1"
        assert paused["settings"]["no_ai"] is True
        config = gate.seen["ai_config"]
        assert gate.seen["sha256_mode"] == "lists"
        assert gate.seen["resume"] is True
        assert gate.seen["enable_ai"] is False
        assert config.model_pass1 == "custom-a"
        assert config.model_pass2 == "custom-b"
        assert config.base_url == "http://127.0.0.1:9/v1"
        assert config.batch_size == 7
        assert config.timeout == 5
        assert config.api_key == SECRET
        status, running = _request(server, "POST", "/api/scan/continue", {})
        assert status == 200
        assert running["state"] == "running"
        finished = _wait_state(server, "finished")
        assert finished["files_processed"] == 3
        assert finished["phase"] is None
        assert finished["error"] is None
    assert sorted(gate.opened) == ["a.txt", "a.txt", "b.txt", "b.txt", "c.txt", "c.txt"]
    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content
    err = capsys.readouterr().err
    assert "scan pause" in err
    assert "scan continue" in err
    _assert_secret_absent(output)


def test_stop_leaves_a_resumable_scan_and_start_finishes_it(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    source, output = _tree(tmp_path)
    before_meta = metadata_snapshot(source)
    before_content = content_snapshot(source)
    gate = _Gate()
    server = make_server(output, 0, scan_runner=gate.runner)
    with _served(server):
        assert _request(server, "POST", "/api/scan/start", _settings(source, output))[0] == 200
        assert gate.first.wait(5)
        status, stopped = _request(server, "POST", "/api/scan/stop", {})
        assert status == 200
        assert stopped["state"] == "stopped"
        assert stopped["phase"] == "inventory"
        assert stopped["files_processed"] == 1
        assert stopped["error"] is None
        with Database(output / "database" / "file_audit.sqlite") as db:
            assert db.get_meta("scan_status") == "interrupted"
        assert len(gate.opened) == 1
        status, again = _request(server, "POST", "/api/scan/start", _settings(source, output, resume=True))
        assert status == 200
        assert again["state"] in {"running", "finished"}
        finished = _wait_state(server, "finished")
        assert finished["files_processed"] == 3
    assert sorted(gate.opened) == ["a.txt", "a.txt", "b.txt", "b.txt", "c.txt", "c.txt"]
    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content
    log = (output / "logs" / "scan.log").read_text(encoding="utf-8")
    assert "interrupted" in log
    assert "scan stop" in capsys.readouterr().err
    _assert_secret_absent(output)


def test_start_reports_finished_progress_errors_and_the_copy_list(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    payload = b"hello-audit"
    (source / "note.txt").write_bytes(payload)
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")
    (source / "jump.txt").symlink_to(outside)
    output = tmp_path / "audit"
    before_meta = metadata_snapshot(source)
    before_content = content_snapshot(source)
    server = make_server(tmp_path / "unused", 0)
    with _served(server):
        body = _settings(source, output, sha256="all", resume=False, api_key=SECRET)
        status, started = _request(server, "POST", "/api/scan/start", body)
        assert status == 200
        assert started["state"] in {"running", "finished"}
        finished = _wait_state(server, "finished")
        assert finished["files_processed"] == 2
        assert finished["files_total"] == 2
        assert finished["phase_total"] == 2
        assert finished["errors"] >= 1
        assert any(item["error"] == "UNSCANNED_REPARSE_POINT" for item in finished["error_samples"])
        assert finished["source"] == os.path.abspath(source)
        assert finished["output"] == str(output)
        assert "api_key" not in finished
        assert not (output / "classification.md").exists()
        code, listing = _request(server, "GET", "/api/files?list=all")
        assert code == 200
        names = {Path(item["path"]).name for item in listing["files"]}
        assert "note.txt" in names
        destination = tmp_path / "rescue"
        code, copied = _request(
            server,
            "POST",
            "/api/copy",
            {"destination": str(destination), "paths": [os.path.join(os.path.abspath(source), "note.txt")]},
        )
        assert code == 200
        assert "copied" in copied
    with Database(output / "database" / "file_audit.sqlite") as db:
        stored = db.get_file(os.path.join(os.path.abspath(source), "note.txt"))
        assert stored is not None
        assert stored.sha256 == hashlib.sha256(payload).hexdigest()
        assert db.get_meta("sha256_mode") == "all"
        assert db.get_meta("scan_status") == "complete"
    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content
    changed = b"changed"
    (source / "note.txt").write_bytes(changed)
    after_edit_meta = metadata_snapshot(source)
    after_edit_content = content_snapshot(source)
    server = make_server(output, 0)
    with _served(server):
        status, resumed = _request(
            server,
            "POST",
            "/api/scan/start",
            _settings(source, output, sha256="all", resume=False, no_ai=True),
        )
        assert status == 200
        assert resumed["state"] in {"running", "finished"}
        _wait_state(server, "finished")
    with Database(output / "database" / "file_audit.sqlite") as db:
        stored = db.get_file(os.path.join(os.path.abspath(source), "note.txt"))
        assert stored is not None
        assert stored.sha256 == hashlib.sha256(changed).hexdigest()
    assert metadata_snapshot(source) == after_edit_meta
    assert content_snapshot(source) == after_edit_content
    assert (destination / "note.txt").read_bytes() == payload
    _assert_secret_absent(output)


def test_a_fault_is_failed_and_a_later_start_can_resume(tmp_path: Path):
    source, output = _tree(tmp_path)
    before_meta = metadata_snapshot(source)
    before_content = content_snapshot(source)

    class Boom(PosixMetadataCollector):
        def enrich(self, path: str, st):
            if os.path.basename(path) == "b.txt":
                raise RuntimeError("fault")
            return super().enrich(path, st)

    armed = {"on": True}

    def runner(source, output, **kwargs):
        if armed["on"]:
            armed["on"] = False
            kwargs["collector"] = Boom()
        return run_scan(source, output, **kwargs)

    server = make_server(output, 0, scan_runner=runner)
    with _served(server):
        status, started = _request(server, "POST", "/api/scan/start", _settings(source, output))
        assert status == 200
        assert started["state"] in {"running", "failed"}
        failed = _wait_terminal(server)
        assert failed["state"] == "failed"
        assert "fault" in (failed["error"] or "")
        status, again = _request(server, "POST", "/api/scan/start", _settings(source, output, resume=True))
        assert status == 200
        assert again["state"] in {"running", "finished"}
        finished = _wait_state(server, "finished")
        assert finished["files_processed"] == 3
        assert finished["error"] is None
    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content
    with Database(output / "database" / "file_audit.sqlite") as db:
        assert db.get_meta("scan_status") == "complete"
        names = {rec.name for rec in db.iter_files() if not rec.is_dir}
        assert names == {"a.txt", "b.txt", "c.txt"}
    _assert_secret_absent(output)


def test_progress_reports_an_earlier_finished_or_interrupted_scan(tmp_path: Path):
    source, output = _tree(tmp_path)
    run_scan(source, output, enable_ai=False)
    server = make_server(output, 0)
    with _served(server):
        _code, payload = _request(server, "GET", "/api/scan")
        assert payload["state"] == "finished"
        assert payload["files_processed"] == 3
        assert payload["source"] == os.path.abspath(source)

    interrupted = tmp_path / "stopped"
    seen = {"n": 0}

    def stop(_rec) -> None:
        seen["n"] += 1
        if seen["n"] == 3:
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        run_scan(source, interrupted, enable_ai=False, on_record=stop)
    server = make_server(interrupted, 0)
    with _served(server):
        _code, payload = _request(server, "GET", "/api/scan")
        assert payload["state"] == "stopped"
        assert payload["files_processed"] >= 1
        assert payload["error"] is None


def test_query_files_returns_a_page_without_dropping_the_total(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    (source / "a.txt").write_text("a", encoding="utf-8")
    (source / "b.txt").write_text("bb", encoding="utf-8")
    (source / "c.txt").write_text("ccc", encoding="utf-8")
    output = tmp_path / "audit"
    run_scan(source, output, enable_ai=False)

    page = query_files(output, {"list": ["all"], "limit": ["1"], "offset": ["1"]})

    assert page["total"] == 3
    assert page["offset"] == 1
    assert page["limit"] == 1
    assert len(page["files"]) == 1
    whole = query_files(output, {"list": ["all"]})
    assert len(whole["files"]) == whole["total"] == 3


def test_query_files_sorts_by_size(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    (source / "a.txt").write_bytes(b"a")
    (source / "b.txt").write_bytes(b"a" * 40)
    output = tmp_path / "audit"
    run_scan(source, output, enable_ai=False)

    listed = query_files(output, {"list": ["all"], "sort": ["size"], "order": ["desc"], "limit": ["1"]})

    assert listed["files"][0]["name"] == "b.txt"
    assert listed["total"] == 2


def test_paths_only_omits_file_contents(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    (source / "note.txt").write_text("secret body", encoding="utf-8")
    output = tmp_path / "audit"
    run_scan(source, output, enable_ai=False)

    slim = query_files(output, {"list": ["all"], "paths_only": ["1"]})

    assert slim["total"] == 1
    assert set(slim["files"][0]) == {"path", "rel_path", "size"}
    assert "secret" not in json.dumps(slim)


def test_verdict_filter_keeps_the_other_counts(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    (source / "a.txt").write_text("a", encoding="utf-8")
    (source / "b.txt").write_text("b", encoding="utf-8")
    output = tmp_path / "audit"
    run_scan(source, output, enable_ai=False)

    listed = query_files(output, {"list": ["all"], "verdict": ["NOT_A_VERDICT"]})

    assert listed["files"] == []
    assert listed["total"] == 0
    assert sum(listed["counts"].values()) == 2
    assert listed["lists"]["all"] == 2


def test_browse_lists_directories_and_refuses_a_file(tmp_path: Path):
    root = tmp_path / "part"
    nested = root / "Keep"
    nested.mkdir(parents=True)
    (root / "note.txt").write_text("x", encoding="utf-8")
    (nested / "inside.txt").write_text("y", encoding="utf-8")

    found = browse_dirs(str(root))

    assert [item["name"] for item in found["dirs"]] == ["Keep"]
    assert found["truncated"] is False
    with pytest.raises(ValueError):
        browse_dirs(str(root / "note.txt"))


def test_browse_route_lists_a_folder_and_rejects_a_file(tmp_path: Path):
    root = tmp_path / "part"
    (root / "Keep").mkdir(parents=True)
    note = root / "note.txt"
    note.write_text("x", encoding="utf-8")
    server = make_server(tmp_path / "audit", 0)
    with _served(server):
        code, payload = _request(server, "GET", "/api/browse?path=" + urllib.parse.quote(str(root)))
        assert code == 200
        assert [item["name"] for item in payload["dirs"]] == ["Keep"]
        code, payload = _request(server, "GET", "/api/browse?path=" + urllib.parse.quote(str(note)))
        assert code == 400
        assert "error" in payload


def test_page_offers_folder_browse_and_file_paging(tmp_path: Path):
    server = make_server(tmp_path, 0)
    with _served(server):
        code, page = _request(server, "GET", "/")
        assert code == 200
        assert isinstance(page, str)
        assert "Browse" in page
        assert 'id="prev"' in page
        assert "Copy selected" in page
        assert "scan-start" in page
        assert 'id="tab-help"' in page
        assert 'id="panel-help"' in page
        assert "Output must not be inside the source." in page
        assert 'querySelectorAll(".file, .folder")' in page
        assert 'querySelectorAll("input[type=checkbox]")' not in page


def test_command_line_settings_fill_the_form_and_the_key_stays_on_the_server(tmp_path: Path):
    source, output = _tree(tmp_path)
    seen: dict = {}

    def runner(_source, _output, **kwargs):
        seen.update(kwargs)

    preset = {"source": str(source), "base_url": "http://127.0.0.1:9/v1", "model": "cli-a", "no_ai": True, "temperature": 1.0}
    server = make_server(output, 0, scan_runner=runner, preset=preset, api_key=SECRET)
    with _served(server):
        code, payload = _request(server, "GET", "/api/scan")
        assert code == 200
        assert payload["preset"] == preset
        assert payload["preset_api_key"] is True
        assert SECRET not in json.dumps(payload)
        body = _settings(source, output, api_key="", temperature=1)
        code, started = _request(server, "POST", "/api/scan/start", body)
        assert code == 200
        assert started["settings"]["temperature"] == 1
        _wait_terminal(server)
    assert seen["ai_config"].api_key == SECRET
    assert seen["ai_config"].temperature == 1.0


def test_ui_command_passes_only_the_scan_options_that_were_given(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from partition_auditor import cli

    calls: list[dict] = []
    monkeypatch.setattr(cli, "serve_ui", lambda out, port, **kwargs: calls.append({"port": port, **kwargs}))
    argv = ["ui", "--out", str(tmp_path), "--port", "8799", "--source", "D:\\", "--model", "m1"]
    assert cli.main(argv + ["--no-ai", "--timeout", "90", "--temperature", "1", "--api-key", "k"]) == 0
    assert cli.main(["ui", "--out", str(tmp_path)]) == 0
    assert calls[0] == {
        "port": 8799,
        "preset": {"source": "D:\\", "model": "m1", "no_ai": True, "timeout": 90.0, "temperature": 1.0},
        "api_key": "k",
    }
    assert calls[1] == {"port": 8765, "preset": {}, "api_key": None}


def test_review_rows_carry_their_reason_group_and_filter_by_it(tmp_path: Path):
    from partition_auditor.models import make_record

    def rec(rel: str, **fields):
        return make_record(path="D:\\" + rel.replace("/", "\\"), rel_path=rel, name=rel.rsplit("/", 1)[-1],
                           ext=rel.rsplit(".", 1)[-1], list_="1", **fields)

    output = tmp_path / "audit"
    with Database(output / "database" / "file_audit.sqlite") as db:
        db.upsert_files([
            rec("Users/Jan/Desktop/a.json", verdict="REVIEW", confidence=0.99, evidence={"demoted_from_list_2": True},
                reasons=["reproducible settings", "safety rules blocked List 2: protected area"]),
            rec("Users/Jan/Desktop/b.lnk", verdict="REVIEW", confidence=0.7, reasons=["a shortcut"],
                ai={"valid": True, "result": {"verdict": "REVIEW", "confidence": 0.7}}),
            rec("Users/Jan/Documents/c.docx", verdict="KEEP", confidence=0.95, reasons=["personal document"]),
        ])
    listed = query_files(output, {"list": ["1"]})
    assert listed["groups"] == {"blocked: protected area": 1, "model unsure": 1}
    rows = {row["name"]: row for row in listed["files"]}
    assert rows["a.json"]["demoted"] is True
    assert "protected area" in rows["a.json"]["why"]
    assert rows["c.docx"]["group"] == ""
    only = query_files(output, {"list": ["1"], "group": ["model unsure"]})
    assert [row["name"] for row in only["files"]] == ["b.lnk"]
    assert only["groups"] == listed["groups"]  # the chips keep their counts while one is chosen


def _assert_secret_absent(output: Path) -> None:
    for path in output.rglob("*"):
        if path.is_file():
            assert SECRET.encode() not in path.read_bytes()


def test_review_group_finds_the_safety_block_before_a_later_note():
    from partition_auditor.models import make_record
    from partition_auditor.ui import _review_group

    rec = make_record(
        path="D:/a.md",
        rel_path="a.md",
        name="a.md",
        ext="md",
        verdict="REVIEW",
        reasons=[
            "model says delete",
            "safety rules blocked List 2: protected area",
            "kept copy: 1 identical copy is on List 2 — rescue this one",
        ],
    )
    assert _review_group(rec) == "blocked: protected area"
