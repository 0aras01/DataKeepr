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


# A corporate HTTP(S)_PROXY would otherwise receive the requests meant for 127.0.0.1.
_DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _request(
    server, method: str, path: str, body: dict | None = None, timeout: float = 30, headers: dict | None = None
):
    url = f"http://{BIND_HOST}:{server.server_address[1]}{path}"
    data = None if body is None else json.dumps(body).encode("utf-8")
    sent = {"Content-Type": "application/json"} if data is not None else {}
    sent.update(headers or {})
    request = urllib.request.Request(url, data=data, method=method, headers=sent)
    try:
        with _DIRECT.open(request, timeout=timeout) as response:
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
        assert 'id="export-start"' in page
        assert "function paintRows()" in page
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


def test_every_answer_arrives_even_when_the_body_was_not_needed(tmp_path: Path):
    # Closing a socket with unread request bytes sends a reset that can destroy the reply (WinError 10053).
    server = make_server(tmp_path / "audit", 0)
    padded = {"pad": "x" * 4_000_000}
    with _served(server):
        assert _request(server, "POST", "/api/scan/stop", padded)[0] == 409
        assert _request(server, "POST", "/api/scan/stop", padded, headers={"Content-Type": "text/plain"})[0] == 415
        assert _request(server, "POST", "/api/scan/stop", padded, headers={"Origin": "https://evil.example"})[0] == 403


def test_other_sites_cannot_drive_the_local_server(tmp_path: Path):
    """A page on another site must not start a scan (it would get the key) or an export, even via DNS rebinding."""
    source, output = _tree(tmp_path)
    calls: list = []
    server = make_server(output, 0, scan_runner=lambda *args, **kwargs: calls.append(args), api_key=SECRET)
    port = server.server_address[1]
    start = _settings(source, output)
    export = {"select": "list1", "format": "folder", "destination": str(tmp_path / "rescue")}
    plain = {"Content-Type": "text/plain"}
    rebound = {"Host": f"evil.example:{port}"}
    with _served(server):
        # text/plain is a "simple" request: any site can send it cross-origin without a preflight.
        assert _request(server, "POST", "/api/scan/start", start, headers=plain)[0] == 415
        assert _request(server, "POST", "/api/export/start", export, headers=plain)[0] == 415
        assert _request(server, "POST", "/api/scan/start", start, headers={"Origin": "https://evil.example"})[0] == 403
        assert _request(server, "POST", "/api/export/start", export, headers={"Origin": "null"})[0] == 403
        assert _request(server, "POST", "/api/scan/start", start, headers=rebound)[0] == 403
        assert _request(server, "GET", "/api/scan", headers=rebound)[0] == 403
        assert _request(server, "GET", "/api/files", headers=rebound)[0] == 403
        assert calls == []
        # The page itself, opened as 127.0.0.1 or localhost, keeps working.
        assert _request(server, "GET", "/", headers={"Host": f"localhost:{port}"})[0] == 200
        own = {"Origin": f"http://localhost:{port}", "Host": f"localhost:{port}"}
        assert _request(server, "POST", "/api/scan/start", start, headers=own)[0] == 200
        _wait_terminal(server)
    assert len(calls) == 1
    assert not (tmp_path / "rescue").exists()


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
        note = os.path.join(os.path.abspath(source), "note.txt")
        body = {"select": "paths", "paths": [note], "format": "folder", "destination": str(destination)}
        code, exported = _request(server, "POST", "/api/export/start", body)
        assert code == 200
        deadline = time.monotonic() + 30
        while exported["state"] in {"running", "stopping"} and time.monotonic() < deadline:
            time.sleep(0.05)
            exported = _request(server, "GET", "/api/export/status")[1]
        assert (exported["state"], exported["copied"]) == ("finished", 1)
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


def test_query_files_filters_counts_and_pages_in_sql(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A real disk has millions of files: a request must not load every record into Python."""
    from partition_auditor.models import make_record

    def rec(rel: str, **fields):
        name = rel.rsplit("/", 1)[-1]
        return make_record(path="D:\\" + rel.replace("/", "\\"), rel_path=rel, name=name,
                           ext=name.rsplit(".", 1)[-1].lower(), **fields)

    output = tmp_path / "audit"
    with Database(output / "database" / "file_audit.sqlite") as db:
        db.upsert_files([
            rec("Użytkownicy/ŁUKASZ/Umowa.PDF", size=500, list_="1", verdict="KEEP", category="personal document",
                pool="B", summary="Umowa najmu"),
            rec("Users/Jan/Temp/cache.tmp", size=10, list_="2", verdict="DELETE", category="cache", pool="A",
                content_sample="temporary data"),
            rec("Users/Jan/Downloads/setup.exe", size=9000, list_="2", verdict="DELETE", category="download", pool="C"),
            rec("Users/Jan/notes.txt", size=40, list_="1", verdict="REVIEW", category="personal note", pool="C",
                evidence={"near_threshold": True}, reasons=["file is older than 2015 — check it"]),
            rec("Windows/odd.dat", size=0, list_="3", verdict="REVIEW", category="system", pool="C"),
            make_record(path="D:\\Users", rel_path="Users", name="Users", ext="", is_dir=True),
        ])

    def loaded_everything(*_args, **_kwargs):
        raise AssertionError("query_files loaded every record")

    monkeypatch.setattr(Database, "iter_files", loaded_everything)

    def names(**query) -> list[str]:
        return [row["name"] for row in query_files(output, {key: [value] for key, value in query.items()})["files"]]

    whole = query_files(output, {"list": ["all"]})
    assert whole["lists"] == {"1": 2, "2": 2, "3": 1, "near": 1, "all": 5}
    assert whole["counts"] == {"KEEP": 1, "DELETE": 2, "REVIEW": 2}
    assert whole["groups"] == {"file is older than 2015": 1, "no reason recorded": 1}
    assert set(whole["files"][0]) == {"path", "rel_path", "name", "ext", "size", "verdict", "category", "pool",
                                      "list_", "confidence", "summary", "content_sample", "thumbnail", "group",
                                      "why", "demoted", "owner", "owner_stale"}
    assert names(list="all") == ["setup.exe", "notes.txt", "cache.tmp", "Umowa.PDF", "odd.dat"]
    assert names(list="all", path="łukasz") == ["Umowa.PDF"]  # SQLite's lower() leaves Ł alone
    assert names(list="all", q="UMOWA") == ["Umowa.PDF"]
    assert names(list="all", q="temporary") == ["cache.tmp"]
    assert names(list="all", category="PERSONAL") == ["notes.txt", "Umowa.PDF"]
    assert names(list="all", pool="c") == ["setup.exe", "notes.txt", "odd.dat"]
    assert names(list="all", ext=".PDF") == ["Umowa.PDF"]
    assert names(list="all", min="40", max="500") == ["notes.txt", "Umowa.PDF"]
    assert names(list="near") == ["notes.txt"]
    assert names(list="2", sort="size", order="desc") == ["setup.exe", "cache.tmp"]
    assert names(list="all", sort="name") == ["cache.tmp", "notes.txt", "odd.dat", "setup.exe", "Umowa.PDF"]
    assert names(list="all", verdict="review", group="no reason recorded") == ["odd.dat"]
    page = query_files(output, {"list": ["all"], "limit": ["2"], "offset": ["1"]})
    assert [row["name"] for row in page["files"]] == ["notes.txt", "cache.tmp"]
    assert page["total"] == 5


def test_an_output_folder_without_a_scan_is_left_without_a_database(tmp_path: Path):
    empty = tmp_path / "no-scan-here"
    empty.mkdir()
    listed = query_files(empty, {"list": ["1"]})
    assert listed["no_scan"] is True
    assert listed["files"] == []
    assert listed["lists"]["all"] == 0
    server = make_server(empty, 0)
    with _served(server):
        code, payload = _request(server, "GET", "/api/files?list=1")
        assert code == 200
        assert payload["no_scan"] is True
        _code, page = _request(server, "GET", "/")
        assert "No scan in this folder yet" in page
    assert list(empty.iterdir()) == []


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
        assert 'id="export-start"' in page
        assert "scan-start" in page
        assert 'id="tab-help"' in page
        assert 'id="panel-help"' in page
        assert "Output must not be inside the source." in page
        assert 'id="scan-temperature-pass2"' in page
        assert "temperature_pass2:" in page
        assert 'id="scan-parallel-requests"' in page
        assert "parallel_requests:" in page
        assert "function paintRows()" in page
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
        body = _settings(source, output, api_key="", temperature=1, temperature_pass2=0, parallel_requests=4)
        code, started = _request(server, "POST", "/api/scan/start", body)
        assert code == 200
        assert started["settings"]["temperature"] == 1
        assert started["settings"]["temperature_pass2"] == 0
        assert started["settings"]["parallel_requests"] == 4
        assert _request(server, "POST", "/api/scan/start", {**body, "temperature_pass2": 3})[0] == 400
        for wrong in (0, 9):
            status, refused = _request(server, "POST", "/api/scan/start", {**body, "parallel_requests": wrong})
            assert (status, refused["error"]) == (400, "parallel_requests must be from 1 to 8")
        _wait_terminal(server)
    assert seen["ai_config"].api_key == SECRET
    assert seen["ai_config"].temperature == 1.0
    assert seen["ai_config"].temperature_pass2 == 0.0
    assert seen["ai_config"].parallel_requests == 4


def test_a_page_scan_reaches_the_jev_model_and_key_but_keeps_the_key_off_the_page(tmp_path: Path):
    source, output = _tree(tmp_path)
    seen: dict = {}

    def runner(_source, _output, **kwargs):
        seen.update(kwargs)

    server = make_server(output, 0, scan_runner=runner)
    body = _settings(source, output, folder_provider="jev", jev_model="jev-2", jev_api_key="tsk-9", api_key="")
    with _served(server):
        code, started = _request(server, "POST", "/api/scan/start", body)
        assert code == 200
        assert started["settings"]["folder_provider"] == "jev"
        assert started["settings"]["jev_model"] == "jev-2"
        assert "jev_api_key" not in json.dumps(started)
        assert "tsk-9" not in json.dumps(started)
        _wait_terminal(server)
    config = seen["ai_config"]
    assert config.folder_provider == "jev"
    assert config.model_jev == "jev-2"
    assert config.jev_api_key == "tsk-9"


def test_ui_command_passes_only_the_scan_options_that_were_given(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from partition_auditor import cli

    calls: list[dict] = []
    monkeypatch.setattr(cli, "serve_ui", lambda out, port, **kwargs: calls.append({"port": port, **kwargs}))
    argv = ["ui", "--out", str(tmp_path), "--port", "8799", "--source", "D:\\", "--model", "m1"]
    assert cli.main(argv + ["--no-ai", "--timeout", "90", "--temperature", "1", "--temperature-pass2", "0",
                            "--parallel-requests", "4", "--api-key", "k"]) == 0
    assert cli.main(["ui", "--out", str(tmp_path)]) == 0
    assert calls[0] == {
        "port": 8799,
        "preset": {"source": "D:\\", "model": "m1", "no_ai": True, "timeout": 90.0, "temperature": 1.0,
                   "temperature_pass2": 0.0, "parallel_requests": 4},
        "api_key": "k",
    }
    assert calls[1] == {"port": None, "preset": {}, "api_key": None}  # None: the first free port from 8765

    def scan(_source, _out, **kwargs):
        calls.append(kwargs)
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "run_scan", scan)
    scan_args = ["--temperature", "1", "--temperature-pass2", "0", "--parallel-requests", "4"]
    assert cli.main(["scan", "D:\\", "--out", str(tmp_path), *scan_args]) == 130
    ai_config = calls[2]["ai_config"]
    assert (ai_config.temperature, ai_config.temperature_pass2, ai_config.parallel_requests) == (1.0, 0.0, 4)


def test_a_busy_default_port_moves_on_and_a_chosen_busy_port_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    import socket

    from partition_auditor import cli, ui

    served: list[int] = []
    monkeypatch.setattr(ui.ThreadingHTTPServer, "serve_forever", lambda self, *a, **k: served.append(self.server_address[1]))
    monkeypatch.setattr(ui.webbrowser, "open", lambda *a, **k: True)
    with socket.socket() as blocker:  # another program on the default port, as mem0 on 8765
        blocker.bind((BIND_HOST, 0))
        blocker.listen()
        busy = blocker.getsockname()[1]
        monkeypatch.setattr(ui, "DEFAULT_PORT", busy)
        assert cli.main(["ui", "--out", str(tmp_path)]) == 0
        assert served and served[0] != busy
        assert cli.main(["ui", "--out", str(tmp_path), "--port", str(busy)]) == 2
    err = capsys.readouterr().err
    assert f"{BIND_HOST}:{busy}" in err
    assert "--port" in err
    assert "Traceback" not in err
    assert len(served) == 1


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
    from partition_auditor.ui import _group_of

    reasons = [
        "model says delete",
        "safety rules blocked List 2: protected area",
        "kept copy: 1 identical copy is on List 2 — rescue this one",
    ]
    assert _group_of(None, reasons, None) == "blocked: protected area"


def test_io_workers_reach_scan_from_the_command_line(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from partition_auditor import cli

    calls: list[dict] = []

    def scan(_source, _out, **kwargs):
        calls.append(kwargs)
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "run_scan", scan)
    assert cli.main(["scan", "D:\\", "--out", str(tmp_path), "--no-ai", "--fast", "--io-workers", "8"]) == 130
    assert calls[0]["io_workers"] == 8
    assert calls[0]["enable_ai"] is False
    # Without the flag run_scan keeps its own default.
    assert cli.main(["scan", "D:\\", "--out", str(tmp_path), "--no-ai"]) == 130
    assert "io_workers" not in calls[1] or calls[1]["io_workers"] is None


def test_io_workers_is_preset_to_the_ui(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from partition_auditor import cli

    calls: list[dict] = []
    monkeypatch.setattr(cli, "serve_ui", lambda out, port, **kwargs: calls.append(kwargs))
    assert cli.main(["ui", "--out", str(tmp_path), "--io-workers", "6"]) == 0
    assert calls[0]["preset"] == {"io_workers": 6}
    assert cli.main(["ui", "--out", str(tmp_path)]) == 0
    assert calls[1]["preset"] == {}


def test_io_workers_bounds_and_page_field():
    import json

    from partition_auditor.ui import _PAGE

    assert 'id="scan-io-workers"' in _PAGE
    assert 'min="1" max="32"' in _PAGE
    assert "ioWorkers" in _PAGE
    assert "scan-io-workers" in _PAGE
    assert json.dumps(True)


def test_parse_scan_settings_io_workers_rejects_out_of_range(tmp_path: Path):
    from partition_auditor.scan_session import ScanRequestError, parse_scan_settings

    assert parse_scan_settings({"source": "D:\\", "io_workers": 32}, default_output=tmp_path).io_workers == 32
    with pytest.raises(ScanRequestError, match="io_workers"):
        parse_scan_settings({"source": "D:\\", "io_workers": 33}, default_output=tmp_path)
    with pytest.raises(ScanRequestError, match="io_workers"):
        parse_scan_settings({"source": "D:\\", "io_workers": 0}, default_output=tmp_path)
