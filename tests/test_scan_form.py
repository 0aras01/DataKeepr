"""The scan form: the model list from the endpoint, the check before a scan, the ETA and the tab title."""

from __future__ import annotations

import http.server
import json
import threading
from pathlib import Path
from typing import ClassVar

from partition_auditor.ui import _PAGE, make_server
from tests.test_scan_ui import SECRET, _request, _served


class _Models(http.server.BaseHTTPRequestHandler):
    seen_auth: ClassVar[list] = []
    refuse_model: str | None = None
    seen_models: ClassVar[list] = []

    def do_GET(self):
        _Models.seen_auth.append(self.headers.get("Authorization"))
        self._answer(200, {"data": [{"id": "m1"}, {"id": "m2"}]})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        _Models.seen_models.append(body["model"])
        if body["model"] == _Models.refuse_model:
            self._answer(400, {"error": {"message": "unknown model"}})
        else:
            self._answer(200, {"choices": [{"message": {"content": '{"ok": true}'}}]})

    def _answer(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class _fake:
    def __enter__(self):
        _Models.seen_auth, _Models.seen_models, _Models.refuse_model = [], [], None
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Models)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self.server.server_address[1]}/v1"

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def test_the_page_lists_the_models_without_seeing_the_key(tmp_path: Path):
    with _fake() as base, _served(make_server(tmp_path / "audit", 0, api_key=SECRET)) as server:
        code, answer = _request(server, "POST", "/api/models", {"base_url": base})
        assert (code, answer) == (200, {"models": ["m1", "m2"]})
        assert _Models.seen_auth == [f"Bearer {SECRET}"]
        code, answer = _request(server, "POST", "/api/models", {"base_url": base, "api_key": "typed"})
        assert code == 200
        assert _Models.seen_auth[-1] == "Bearer typed"
        assert SECRET not in json.dumps(_request(server, "GET", "/api/scan")[1])
        assert SECRET not in _PAGE


def test_an_unreachable_endpoint_is_a_502_with_a_message(tmp_path: Path):
    with _served(make_server(tmp_path / "audit", 0)) as server:
        code, answer = _request(server, "POST", "/api/models", {"base_url": "http://127.0.0.1:9/v1", "timeout": 2})
        assert code == 502
        assert answer["error"]


def test_the_check_probes_both_models_and_reports_a_refusal(tmp_path: Path):
    with _fake() as base, _served(make_server(tmp_path / "audit", 0, api_key=SECRET)) as server:
        body = {"base_url": base, "model": "m1", "model_pass2": "m2", "temperature": 0.2, "temperature_pass2": None}
        assert _request(server, "POST", "/api/models/check", body) == (200, {"ok": True})
        assert _Models.seen_models == ["m1", "m2"]
        assert _Models.seen_auth[0] == f"Bearer {SECRET}"
        _Models.refuse_model = "m2"
        code, answer = _request(server, "POST", "/api/models/check", body)
        assert code == 200
        assert answer["ok"] is False
        assert "m2" in answer["error"]
        assert "unknown model" in answer["error"]
        assert SECRET not in answer["error"]


def test_the_check_reports_an_unreachable_endpoint(tmp_path: Path):
    with _served(make_server(tmp_path / "audit", 0)) as server:
        body = {"base_url": "http://127.0.0.1:9/v1", "model": "m1", "model_pass2": "m2", "timeout": 2}
        code, answer = _request(server, "POST", "/api/models/check", body)
        assert code == 200
        assert answer["ok"] is False
        assert "unreachable" in answer["error"]


def test_the_check_uses_jev_when_the_folder_provider_is_jev(tmp_path: Path, monkeypatch):
    seen = {}
    ok = {"ok": True}

    def fake_check_jev(config, client):
        seen["model"] = config.model_jev
        seen["key"] = config.jev_api_key

    monkeypatch.setattr("partition_auditor.ui.check_jev", fake_check_jev)
    with _served(make_server(tmp_path / "audit", 0)) as server:
        body = {"folder_provider": "jev", "jev_model": "jev-2", "jev_api_key": "tsk-9"}
        code, answer = _request(server, "POST", "/api/models/check", body)
    assert code == 200
    assert answer == ok
    assert seen == {"model": "jev-2", "key": "tsk-9"}


def test_the_form_has_the_model_list_and_the_check():
    for needle in ('id="model-ids"', 'list="model-ids"', 'id="scan-load-models"', 'id="scan-check"', 'id="model-check"'):
        assert needle in _PAGE, needle


def test_the_page_shows_an_eta_and_the_progress_in_the_tab_title():
    for needle in ("document.title", '"ETA "', "Done — Partition Auditor", "Stopped — Partition Auditor", "Partition Auditor"):
        assert needle in _PAGE, needle
