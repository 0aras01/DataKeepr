"""Two-pass classifier with a fake endpoint. No network."""

import json
import threading
from pathlib import Path

import pytest

from partition_auditor.classifier import (
    ClassifierConfig,
    LLMRequestRejected,
    LLMTimeout,
    LLMUnreachable,
    MeasuredClient,
    RequestStats,
    _in_order,
    check_endpoint,
    classify_records,
    config_from_rules,
    parse_model_list,
    parse_results,
    resolve_api_key,
    validate_response,
)
from partition_auditor.content import extract_file
from partition_auditor.controller import run_scan
from partition_auditor.db import Database
from partition_auditor.manual_review import MANUAL_REVIEW_REASON, is_manual_review
from partition_auditor.models import make_record


def _payload(path: str, *, verdict: str = "KEEP", confidence: float = 0.96, **extra) -> dict:
    body = {
        "path": path,
        "detected_type": "TXT",
        "language": "pl",
        "category": "document",
        "summary": "A note.",
        "contains_personal_data": verdict != "DELETE",
        "contains_financial_or_legal_information": False,
        "contains_unique_user_content": verdict == "KEEP",
        "origin_assessment": "probably_user_document",
        "content_read": "full",
        "verdict": verdict,
        "confidence": confidence,
        "future_value": 5,
        "reusability": 4,
        "reasons": ["Recorded reason."],
        "uncertainties": [],
    }
    body.update(extra)
    return body


def _response(items: list[dict]) -> str:
    return json.dumps({"results": items})


class FakeClient:
    def __init__(self, responses: list) -> None:
        self._responses = list(responses)
        self.calls: list[dict] = []

    def complete(self, *, model: str, messages, timeout: float) -> str:
        self.calls.append({"model": model, "timeout": timeout, "messages": messages})
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _store(tmp_path: Path, *records):
    db = Database(tmp_path / "audit.sqlite")
    db.open()
    for rec in records:
        db.upsert_file(rec)
    return db


def test_validation_rejects_contradictions_and_bad_ranges():
    path = r"D:\a.txt"
    assert validate_response(_payload(path), path) == []
    bad = _payload(path, verdict="DELETE", contains_personal_data=True, contains_unique_user_content=False)
    assert any("contradicts" in error for error in validate_response(bad, path))
    ranged = _payload(path, confidence=1.4)
    assert any("confidence" in error for error in validate_response(ranged, path))
    assert validate_response({"path": path}, path)


def test_fenced_json_and_model_list_parse():
    text = "```json\n" + _response([_payload(r"D:\a.txt")]) + "\n```"
    found, error = parse_results(text)
    assert error is None
    assert r"D:\a.txt" in found
    assert parse_model_list({"data": [{"id": "qwen3-8b"}, {"id": ""}]}) == ["qwen3-8b"]


def test_api_key_resolution_order(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("PARTITION_AUDITOR_API_KEY", raising=False)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    assert resolve_api_key(None) == ""
    (tmp_path / ".unsloth").mkdir()
    (tmp_path / ".unsloth" / "api_key").write_text(" from-file \n", encoding="utf-8")
    assert resolve_api_key(None) == "from-file"
    monkeypatch.setenv("PARTITION_AUDITOR_API_KEY", "from-env")
    assert resolve_api_key(None) == "from-env"
    assert resolve_api_key(" explicit ") == "explicit"


def test_config_from_rules_reads_saved_models_and_cli_overrides(tmp_path: Path):
    rules = tmp_path / "decision_rules.yaml"
    rules.write_text("models:\n  pass1: small-x\n  pass2: big-y\n", encoding="utf-8")
    config = config_from_rules(rules)
    assert config.model_pass1 == "small-x"
    assert config.model_pass2 == "big-y"
    overridden = config_from_rules(rules, model_pass1="cli-z")
    assert overridden.model_pass1 == "cli-z"
    assert overridden.model_pass2 == "big-y"
    bare = tmp_path / "bare.yaml"
    bare.write_text("pass1_confident_keep: 0.9\n", encoding="utf-8")
    fallback = config_from_rules(bare)
    assert fallback.model_pass1 == ClassifierConfig.model_pass1
    assert fallback.model_pass2 == ClassifierConfig.model_pass2


def test_cli_empty_model_ids_fall_back_to_rules_defaults():
    from partition_auditor.cli import _model_override

    assert _model_override(None) is None
    assert _model_override("") is None
    assert _model_override("   ") is None
    assert _model_override(" cli-z ") == "cli-z"
    rules = Path(__file__).resolve().parents[1] / "rules" / "decision_rules.yaml"
    config = config_from_rules(rules, model_pass1=_model_override(""), model_pass2=_model_override(""))
    assert config.model_pass1 != ""
    assert config.model_pass2 != ""


def test_invalid_json_is_retried_then_review_not_list_2(tmp_path: Path):
    path = r"D:\notes.txt"
    rec = make_record(path=path, rel_path="notes.txt", name="notes.txt", ext="txt", quick_hash="h1", size=10)
    db = _store(tmp_path, rec)
    client = FakeClient(["not-json", "still bad", _response([_payload(path)])])
    config = ClassifierConfig(max_retries=2, batch_size=10, pass1_keep=0.85, pass1_delete=0.95)
    classify_records(db, config, client, output=tmp_path)
    stored = db.get_file(path)
    assert stored is not None
    assert stored.verdict == "KEEP"
    assert stored.list_ == "1"
    assert stored.ai["valid"] is True
    assert len(client.calls) == 3
    db.close()


def test_pass1_confident_keep_skips_pass2_and_is_idempotent(tmp_path: Path):
    path = r"D:\notes.txt"
    rec = make_record(
        path=path,
        rel_path="notes.txt",
        name="notes.txt",
        ext="txt",
        quick_hash="abc",
        size=4,
        content_sample="Umowa o świadczenie",
        extraction_status="full",
    )
    db = _store(tmp_path, rec)
    client = FakeClient([_response([_payload(path, confidence=0.97)])])
    config = ClassifierConfig(model_pass1="cheap", model_pass2="strong", pass1_keep=0.85, pass1_delete=0.95)
    classify_records(db, config, client, output=tmp_path)
    assert [call["model"] for call in client.calls] == ["cheap"]
    classify_records(db, config, client, output=tmp_path)
    assert len(client.calls) == 1
    stored = db.get_file(path)
    assert stored.ai["quick_hash"] == "abc"
    assert stored.ai["complete"] is True
    assert stored.language == "pl"
    db.close()


def test_uncertain_pass1_goes_to_pass2_and_delete_is_not_list_2(tmp_path: Path):
    path = r"D:\Windows\Temp\cache.tmp"
    rec = make_record(path=path, rel_path="Windows/Temp/cache.tmp", name="cache.tmp", ext="tmp", quick_hash="t", size=3)
    db = _store(tmp_path, rec)
    client = FakeClient(
        [
            _response(
                [
                    _payload(
                        path,
                        verdict="REVIEW",
                        confidence=0.4,
                        contains_personal_data=False,
                        contains_unique_user_content=False,
                    )
                ]
            ),
            _response(
                [
                    _payload(
                        path,
                        verdict="DELETE",
                        confidence=0.97,
                        contains_personal_data=False,
                        contains_unique_user_content=False,
                        category="cache",
                        origin_assessment="probably_cache",
                    )
                ]
            ),
        ]
    )
    config = ClassifierConfig(model_pass1="cheap", model_pass2="strong", pass1_keep=0.85, pass1_delete=0.95)
    classify_records(db, config, client, output=tmp_path)
    assert [call["model"] for call in client.calls] == ["cheap", "strong"]
    stored = db.get_file(path)
    assert stored.verdict == "DELETE"
    assert stored.list_ is None
    assert stored.ai["result"]["verdict"] == "DELETE"
    report = (tmp_path / "classification.md").read_text(encoding="utf-8")
    assert "DELETE" in report
    assert "List 2 is not assigned" in report
    db.close()


def test_extension_mismatch_delete_becomes_review(tmp_path: Path):
    path = r"D:\notes.txt"
    rec = make_record(
        path=path,
        rel_path="notes.txt",
        name="notes.txt",
        ext="txt",
        quick_hash="m",
        size=8,
        ext_mismatch=True,
        magic_type="jpeg",
    )
    db = _store(tmp_path, rec)
    delete = _payload(
        path,
        verdict="DELETE",
        confidence=0.99,
        contains_personal_data=False,
        contains_unique_user_content=False,
        category="unknown",
        origin_assessment="unknown",
    )
    client = FakeClient([_response([delete]), _response([delete])])
    config = ClassifierConfig(pass1_keep=0.85, pass1_delete=0.95, model_pass1="cheap", model_pass2="strong")
    classify_records(db, config, client, output=tmp_path)
    stored = db.get_file(path)
    assert stored.verdict == "REVIEW"
    assert stored.list_ == "1"
    assert stored.list_ != "2"
    assert "safety rule blocks DELETE" in stored.reasons
    db.close()


def test_unreachable_model_raises_and_a_rerun_resumes(tmp_path: Path):
    path = r"D:\a.txt"
    rec = make_record(path=path, rel_path="a.txt", name="a.txt", ext="txt", quick_hash="u", size=1)
    db = _store(tmp_path, rec)
    client = FakeClient([LLMUnreachable("connection refused"), _response([_payload(path)])])
    config = ClassifierConfig(max_retries=0)
    with pytest.raises(LLMUnreachable, match="after 1 attempts"):
        classify_records(db, config, client, output=tmp_path)
    stored = db.get_file(path)
    assert stored.verdict is None
    assert stored.ai is None
    classify_records(db, config, client, output=tmp_path)
    stored = db.get_file(path)
    assert stored.verdict == "KEEP"
    assert len(client.calls) == 2
    db.close()


def test_batches_respect_the_configured_size(tmp_path: Path):
    records = [
        make_record(path=f"D:\\{name}", rel_path=name, name=name, ext="txt", quick_hash=name, size=1)
        for name in ("a.txt", "b.txt", "c.txt")
    ]
    db = _store(tmp_path, *records)
    client = FakeClient(
        [
            _response([_payload(records[0].path), _payload(records[1].path)]),
            _response([_payload(records[2].path)]),
        ]
    )
    classify_records(db, ClassifierConfig(batch_size=2, pass1_keep=0.85), client, output=tmp_path)
    assert len(client.calls) == 2
    db.close()


def test_manual_review_formats_are_not_opened_or_sent_to_the_model(tmp_path: Path):
    opened: list[str] = []

    def opener(path: str):
        opened.append(path)
        raise AssertionError(path)

    for ext, magic in (
        ("doc", "ole"),
        ("xls", "ole"),
        ("ppt", "ole"),
        ("pst", None),
        ("7z", "sevenzip"),
        ("rar", "rar"),
    ):
        assert is_manual_review(ext, magic)
        result = extract_file(
            str(tmp_path / f"file.{ext}"),
            rel_path=f"file.{ext}",
            ext=ext,
            magic=magic,
            size=20,
            opener=opener,
        )
        assert result.status == "metadata_only"
        assert result.summary == MANUAL_REVIEW_REASON
        assert result.evidence["manual_review"] is True
    assert opened == []

    path = r"D:\backup.pst"
    rec = make_record(path=path, rel_path="backup.pst", name="backup.pst", ext="pst", quick_hash="pst", size=50)
    db = _store(tmp_path, rec)
    client = FakeClient(
        [
            _response(
                [
                    _payload(
                        path,
                        verdict="DELETE",
                        confidence=0.99,
                        contains_personal_data=False,
                        contains_unique_user_content=False,
                    )
                ]
            )
        ]
    )
    classify_records(db, ClassifierConfig(), client, output=tmp_path)
    stored = db.get_file(path)
    assert client.calls == []
    assert stored.verdict == "REVIEW"
    assert stored.list_ == "1"
    assert stored.category == "mail_store"
    assert MANUAL_REVIEW_REASON in stored.reasons
    assert stored.list_ != "2"
    db.close()


def test_missing_cosmetic_fields_are_filled_not_rejected(tmp_path: Path):
    path = r"D:\notes.txt"
    rec = make_record(path=path, rel_path="notes.txt", name="notes.txt", ext="txt", quick_hash="c1", size=10)
    db = _store(tmp_path, rec)
    payload = _payload(path)
    for key in ("detected_type", "language", "summary", "reasons"):
        del payload[key]
    assert validate_response(payload, path) == []
    client = FakeClient([_response([payload])])
    classify_records(db, ClassifierConfig(pass1_keep=0.85), client, output=tmp_path)
    stored = db.get_file(path)
    assert stored.ai["valid"] is True
    assert stored.verdict == "KEEP"
    assert stored.summary
    assert stored.reasons
    db.close()


def test_missing_decision_fields_are_still_rejected():
    path = r"D:\notes.txt"
    payload = _payload(path)
    del payload["verdict"]
    assert validate_response(payload, path)


def test_null_cosmetic_fields_are_filled_not_rejected(tmp_path: Path):
    """The small model answers `"language": null` for photos without text; the
    verdict must survive instead of becoming 'AI response failed validation'."""
    path = r"D:\Test1\label.jpg"
    rec = make_record(path=path, rel_path="label.jpg", name="label.jpg", ext="jpg", quick_hash="n1", size=10)
    db = _store(tmp_path, rec)
    payload = _payload(path, contains_personal_data=True, contains_unique_user_content=True)
    for key in ("detected_type", "language", "summary", "reasons", "uncertainties", "origin_assessment"):
        payload[key] = None
    assert validate_response(payload, path) == []
    client = FakeClient([_response([payload])])
    classify_records(db, ClassifierConfig(pass1_keep=0.85), client, output=tmp_path)
    stored = db.get_file(path)
    assert stored.ai["valid"] is True
    assert stored.verdict == "KEEP"
    assert stored.ai["result"]["uncertainties"] == []
    assert stored.ai["result"]["language"] == ""
    assert stored.ai["result"]["origin_assessment"] == "unknown"
    db.close()


def test_classification_reports_batch_progress(tmp_path: Path):
    paths = [rf"D:\notes{i}.txt" for i in range(3)]
    records = [
        make_record(path=path, rel_path=f"notes{i}.txt", name=f"notes{i}.txt", ext="txt", quick_hash=f"h{i}", size=10)
        for i, path in enumerate(paths)
    ]
    db = _store(tmp_path, *records)
    items = [_payload(path, contains_personal_data=True, contains_unique_user_content=True) for path in paths]
    client = FakeClient([_response(items)])
    seen: list[tuple] = []
    classify_records(
        db,
        ClassifierConfig(pass1_keep=0.85, batch_size=10),
        client,
        output=tmp_path,
        on_progress=lambda done, total, current=None: seen.append((done, total, current)),
    )
    assert seen[0] == (0, 0, None)
    assert (0, 3, paths[0] + " (+2 more in this batch)") in seen  # sent before the model answers
    assert seen[-1] == (3, 3, None)
    db.close()


def test_echoed_input_is_rejected_with_a_clear_error(tmp_path: Path):
    path = r"D:\notes.txt"
    echo = {"path": path, "name": "notes.txt", "extension": "txt", "size": 10, "mtime": 1.0, "content_sample": ""}
    errors = validate_response(echo, path)
    assert any("echo" in error for error in errors)
    rec = make_record(path=path, rel_path="notes.txt", name="notes.txt", ext="txt", quick_hash="e1", size=10)
    db = _store(tmp_path, rec)
    client = FakeClient([_response([echo])])
    classify_records(db, ClassifierConfig(max_retries=0), client, output=tmp_path)
    stored = db.get_file(path)
    assert stored.verdict == "REVIEW"
    assert stored.list_ == "1"
    assert any("echo" in error for error in stored.ai["validation_errors"])
    db.close()


def test_pass1_prompt_includes_examples():
    from partition_auditor.classifier import build_messages

    rec = make_record(path=r"D:\a.txt", rel_path="a.txt", name="a.txt", ext="txt", size=1)
    messages = build_messages([rec], pass_no=1, siblings={})
    assert "Example KEEP" in messages[0]["content"]


def test_client_requests_json_object_and_falls_back_when_unsupported(monkeypatch):
    import urllib.error
    import urllib.request

    from partition_auditor.classifier import UrllibChatClient

    captured: list[dict] = []

    class FakeResponse:
        def read(self):
            return json.dumps({"choices": [{"message": {"content": "{}"}}]}).encode("utf-8")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(request, timeout=None):
        captured.append(json.loads(request.data))
        if len(captured) == 1:
            raise urllib.error.HTTPError(request.full_url, 400, "Bad Request", {}, None)
        return FakeResponse()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    # A non-loopback host: loopback endpoints use a proxy-free opener, not urlopen.
    client = UrllibChatClient(ClassifierConfig(base_url="http://model.example/v1"))
    messages = [{"role": "user", "content": "x"}]
    client.complete(model="m", messages=messages, timeout=5)
    assert captured[0]["response_format"] == {"type": "json_object"}
    assert "response_format" not in captured[1]
    client.complete(model="m", messages=messages, timeout=5)
    assert "response_format" not in captured[2]


def test_client_keeps_json_mode_when_the_plain_request_is_refused_too(monkeypatch):
    import urllib.error
    import urllib.request

    from partition_auditor.classifier import LLMRequestRejected, UrllibChatClient

    captured: list[dict] = []

    def fake_urlopen(request, timeout=None):
        captured.append(json.loads(request.data))
        raise urllib.error.HTTPError(request.full_url, 400, "Bad Request", {}, None)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    client = UrllibChatClient(ClassifierConfig(base_url="http://model.example/v1"))
    messages = [{"role": "user", "content": "x"}]
    with pytest.raises(LLMRequestRejected):
        client.complete(model="m", messages=messages, timeout=5)
    with pytest.raises(LLMRequestRejected):
        client.complete(model="m", messages=messages, timeout=5)
    assert "response_format" in captured[0]
    assert "response_format" not in captured[1]
    assert "response_format" in captured[2]


def test_client_sends_the_configured_temperature(monkeypatch):
    import urllib.error
    import urllib.request

    from partition_auditor.classifier import LLMRequestRejected, UrllibChatClient

    captured: list[dict] = []

    def fake_urlopen(request, timeout=None):
        captured.append(json.loads(request.data))
        raise urllib.error.HTTPError(request.full_url, 400, "Bad Request", {}, None)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    messages = [{"role": "user", "content": "x"}]
    for config in (ClassifierConfig(base_url="http://model.example/v1"),
                   ClassifierConfig(base_url="http://model.example/v1", temperature=1)):
        with pytest.raises(LLMRequestRejected):
            UrllibChatClient(config).complete(model="m", messages=messages, timeout=5)
    assert captured[0]["temperature"] == 0
    assert captured[-1]["temperature"] == 1


def test_the_pass_2_model_can_have_its_own_temperature(monkeypatch):
    # GNAI's GPT models accept only 1; kimi or deepseek as pass 2 at 0 gives repeatable answers.
    import urllib.error
    import urllib.request

    import partition_auditor.classifier as classifier_mod
    from partition_auditor.classifier import LLMRequestRejected, UrllibChatClient

    captured: list[dict] = []

    def fake_urlopen(request, timeout=None):
        captured.append(json.loads(request.data))
        raise urllib.error.HTTPError(request.full_url, 400, "Bad Request", {}, None)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    config = ClassifierConfig(
        base_url="http://model.example/v1", model_pass1="gpt", model_pass2="kimi", temperature=1, temperature_pass2=0
    )
    for model in ("gpt", "kimi"):
        with pytest.raises(LLMRequestRejected):
            UrllibChatClient(config).complete(model=model, messages=[{"role": "user", "content": "x"}], timeout=5)
    assert {body["model"]: body["temperature"] for body in captured} == {"gpt": 1, "kimi": 0}
    # Left out, pass 2 keeps --temperature as before.
    assert ClassifierConfig(model_pass1="gpt", model_pass2="kimi", temperature=1).temperature_for("kimi") == 1
    monkeypatch.setattr(classifier_mod, "list_models", lambda config, *, timeout=None: [])
    with pytest.raises(LLMUnreachable) as caught:
        check_endpoint(config, client=_ProbeClient({"kimi": LLMRequestRejected("HTTP Error 400: temperature")}))
    assert "temperature 0 " in str(caught.value)
    assert "--temperature-pass2" in str(caught.value)


def test_loopback_endpoint_is_reached_without_the_proxy_variables(monkeypatch):
    import http.server
    import threading

    from partition_auditor.classifier import list_models

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"data": [{"id": "m1"}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # A dead proxy and a CIDR-only NO_PROXY, as on corporate machines.
        for name in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
            monkeypatch.setenv(name, "http://127.0.0.1:9")
        for name in ("NO_PROXY", "no_proxy"):
            monkeypatch.setenv(name, "127.0.0.0/8")
        port = server.server_address[1]
        assert list_models(ClassifierConfig(base_url=f"http://127.0.0.1:{port}/v1"), timeout=5) == ["m1"]
    finally:
        server.shutdown()
        server.server_close()


def test_refused_batch_is_split_and_only_the_refused_file_becomes_review(tmp_path: Path):
    from partition_auditor.classifier import LLMRequestRejected

    names = ("a.txt", "b.txt", "poison.txt", "d.txt")
    records = [
        make_record(path=f"D:\\{name}", rel_path=name, name=name, ext="txt", quick_hash=name, size=1)
        for name in names
    ]
    db = _store(tmp_path, *records)

    class RefusingClient:
        calls = 0

        def complete(self, *, model, messages, timeout):
            RefusingClient.calls += 1
            files = json.loads(messages[-1]["content"])["files"]
            paths = [item["path"] for item in files]
            if any(path.endswith("poison.txt") for path in paths):
                raise LLMRequestRejected("HTTP Error 400: Bad Request — exceeds the context size")
            return _response([_payload(path) for path in paths])

    config = ClassifierConfig(batch_size=4, retry_batch_size=2, max_retries=0, pass1_keep=0.85)
    classify_records(db, config, RefusingClient(), output=tmp_path)
    for rec in records:
        stored = db.get_file(rec.path)
        if rec.name == "poison.txt":
            assert stored.verdict == "REVIEW"
            assert stored.ai["valid"] is False
            assert any("refused" in error for error in stored.ai["validation_errors"])
        else:
            assert stored.verdict == "KEEP", rec.path
    db.close()


def test_timed_out_batch_is_split_but_a_hung_server_still_stops_the_scan(tmp_path: Path):
    from partition_auditor.classifier import LLMTimeout

    def records(prefix: str):
        return [
            make_record(path=f"D:\\{prefix}{i}.txt", rel_path=f"{prefix}{i}.txt", name=f"{prefix}{i}.txt",
                        ext="txt", quick_hash=f"{prefix}{i}", size=1)
            for i in range(4)
        ]

    class SlowClient:  # answers at most `limit` files within the timeout
        def __init__(self, limit: int) -> None:
            self.limit = limit

        def complete(self, *, model, messages, timeout):
            paths = [item["path"] for item in json.loads(messages[-1]["content"])["files"]]
            if len(paths) > self.limit:
                raise LLMTimeout("no answer within 60 s")
            return _response([_payload(path) for path in paths])

    config = ClassifierConfig(batch_size=4, retry_batch_size=2, max_retries=0, retry_backoff=0, pass1_keep=0.85)
    slow = records("slow")
    (tmp_path / "slow").mkdir()
    db = _store(tmp_path / "slow", *slow)
    classify_records(db, config, SlowClient(limit=2), output=tmp_path / "slow")
    assert all(db.get_file(rec.path).verdict == "KEEP" for rec in slow)
    db.close()

    (tmp_path / "hung").mkdir()
    db = _store(tmp_path / "hung", *records("hung"))
    with pytest.raises(LLMUnreachable, match="--timeout"):
        classify_records(db, config, SlowClient(limit=0), output=tmp_path / "hung")
    db.close()


def test_a_read_timeout_is_a_timeout_but_a_failed_connect_is_unreachable(monkeypatch: pytest.MonkeyPatch):
    import urllib.error

    from partition_auditor import classifier

    client = classifier.UrllibChatClient(ClassifierConfig(base_url="http://model.example/v1"))
    for error, expected in (
        (TimeoutError("timed out"), classifier.LLMTimeout),
        (urllib.error.URLError(TimeoutError("timed out")), LLMUnreachable),
    ):
        def fail(request, *, timeout, error=error):
            raise error

        monkeypatch.setattr(classifier, "_open", fail)
        with pytest.raises(LLMUnreachable) as caught:
            client.complete(model="m", messages=[], timeout=1)
        assert type(caught.value) is expected


def test_malformed_model_values_are_rejected_not_raised(tmp_path: Path):
    path = r"D:\notes.txt"
    assert validate_response(_payload(path, category=["document"]), path)
    assert validate_response(_payload(path, verdict={"KEEP": 1}), path)
    assert validate_response(_payload(path, origin_assessment=["probably_download"]), path)
    assert validate_response(_payload(path, content_read=["full"]), path)
    rec = make_record(path=path, rel_path="notes.txt", name="notes.txt", ext="txt", quick_hash="m1", size=10)
    db = _store(tmp_path, rec)
    payload = _payload(path, reasons=[{"reason": "a note"}])
    del payload["summary"]
    classify_records(db, ClassifierConfig(max_retries=0), FakeClient([_response([payload])]), output=tmp_path)
    stored = db.get_file(path)
    assert stored.verdict == "REVIEW"
    assert stored.ai["valid"] is False
    db.close()


def test_a_delete_without_any_reason_is_not_accepted():
    path = r"D:\Stuff\thing.dat"
    bare = {
        "path": path,
        "category": "unknown",
        "contains_personal_data": False,
        "contains_financial_or_legal_information": False,
        "contains_unique_user_content": False,
        "verdict": "DELETE",
        "confidence": 0.97,
        "uncertainties": [],
    }
    assert any("reason" in error for error in validate_response(bare, path))
    assert validate_response({**bare, "reasons": ["Installer cache, downloadable again."]}, path) == []


def test_a_reusable_pass1_keep_below_the_delete_bar_goes_to_pass_2(tmp_path: Path):
    path = r"D:\Stuff\notes.txt"
    rec = make_record(path=path, rel_path="Stuff/notes.txt", name="notes.txt", ext="txt", quick_hash="r1", size=10)
    db = _store(tmp_path, rec)
    keep = _payload(
        path,
        confidence=0.9,
        category="download",
        origin_assessment="probably_download",
        contains_personal_data=False,
        contains_unique_user_content=False,
    )
    client = FakeClient([_response([keep]), _response([keep])])
    classify_records(db, ClassifierConfig(pass1_keep=0.85, pass1_delete=0.95), client, output=tmp_path)
    assert len(client.calls) == 2
    assert db.get_file(path).ai["pass"] == 2
    db.close()


def test_a_cached_answer_comes_back_only_for_the_same_model_input(tmp_path: Path):
    """A better extractor, or a copy in another folder, shows the model something else: ask again."""
    rec = make_record(
        path=r"D:\a.txt", rel_path="a.txt", name="a.txt", ext="txt", quick_hash="same", size=1, content_sample="old"
    )
    db = _store(tmp_path, rec)
    config = ClassifierConfig(batch_size=1, max_retries=0, retry_backoff=0, pass1_keep=0.85)
    classify_records(db, config, FakeClient([_response([_payload(rec.path)])]))
    db.upsert_file(rec)  # a new scan of the same disk into this output folder keeps the cache
    classify_records(db, config, FakeClient([]))
    assert db.get_file(rec.path).verdict == "KEEP"
    better = make_record(path=rec.path, rel_path=rec.rel_path, name=rec.name, ext="txt", quick_hash="same", size=1,
                         content_sample="new")  # same bytes, read better by a newer extractor
    db.upsert_file(better)
    client = FakeClient([_response([_payload(rec.path, reasons=["Read again."])])])
    classify_records(db, config, client)
    assert len(client.calls) == 1
    assert db.get_file(rec.path).ai["result"]["reasons"] == ["Read again."]
    copy = make_record(path=r"D:\Old\a.txt", rel_path="Old/a.txt", name="a.txt", ext="txt", quick_hash="same", size=1,
                       content_sample="new")
    db.upsert_file(copy)
    client = FakeClient([_response([_payload(copy.path)])])
    classify_records(db, config, client)
    assert len(client.calls) == 1
    db.close()


def test_pass_2_on_the_same_model_asks_again_instead_of_reusing_pass_1(tmp_path: Path):
    rec = make_record(path=r"D:\a.txt", rel_path="a.txt", name="a.txt", ext="txt", quick_hash="q", size=1)
    db = _store(tmp_path, rec)
    config = ClassifierConfig(model_pass1="same", model_pass2="same", max_retries=0, pass1_keep=0.85)
    unsure = _payload(rec.path, verdict="REVIEW", confidence=0.5)
    client = FakeClient([_response([unsure]), _response([_payload(rec.path)])])
    classify_records(db, config, client)
    assert len(client.calls) == 2
    assert db.get_file(rec.path).ai["pass"] == 2
    db.close()


def test_default_batch_size_is_small_model_friendly():
    assert ClassifierConfig().batch_size == 10


def test_invalid_batch_is_retried_in_smaller_chunks(tmp_path: Path):
    records = [
        make_record(path=f"D:\\{name}", rel_path=name, name=name, ext="txt", quick_hash=name, size=1)
        for name in ("a.txt", "b.txt", "c.txt", "d.txt", "e.txt", "f.txt")
    ]
    db = _store(tmp_path, *records)
    echo = _response([{"path": rec.path, "name": rec.name, "size": 1} for rec in records])
    chunks = [
        _response([_payload(records[0].path), _payload(records[1].path)]),
        _response([_payload(records[2].path), _payload(records[3].path)]),
        _response([_payload(records[4].path), _payload(records[5].path)]),
    ]
    client = FakeClient([echo, *chunks])
    config = ClassifierConfig(batch_size=6, retry_batch_size=2, max_retries=0, pass1_keep=0.85)
    classify_records(db, config, client, output=tmp_path)
    assert len(client.calls) == 4
    for rec in records:
        stored = db.get_file(rec.path)
        assert stored.ai["valid"] is True, rec.path
        assert stored.verdict == "KEEP", rec.path
    db.close()


def test_network_error_is_retried_with_backoff(tmp_path: Path, monkeypatch):
    import partition_auditor.classifier as classifier_mod

    sleeps: list[float] = []
    monkeypatch.setattr(classifier_mod.time, "sleep", lambda s: sleeps.append(s))
    path = r"D:\a.txt"
    rec = make_record(path=path, rel_path="a.txt", name="a.txt", ext="txt", quick_hash="n1", size=1)
    db = _store(tmp_path, rec)
    client = FakeClient([LLMUnreachable("refused"), LLMUnreachable("refused"), _response([_payload(path)])])
    config = ClassifierConfig(max_retries=2, retry_backoff=1.0, pass1_keep=0.85)
    classify_records(db, config, client, output=tmp_path)
    stored = db.get_file(path)
    assert stored.verdict == "KEEP"
    assert sleeps == [1.0, 2.0]
    db.close()


def test_unreachable_batch_stops_the_pass_and_leaves_files_pending(tmp_path: Path):
    rec1 = make_record(path=r"D:\a.txt", rel_path="a.txt", name="a.txt", ext="txt", quick_hash="a", size=1)
    rec2 = make_record(path=r"D:\b.txt", rel_path="b.txt", name="b.txt", ext="txt", quick_hash="b", size=1)
    db = _store(tmp_path, rec1, rec2)
    client = FakeClient([LLMUnreachable("refused"), _response([_payload(rec2.path)])])
    config = ClassifierConfig(batch_size=1, max_retries=0, retry_backoff=0, pass1_keep=0.85)
    with pytest.raises(LLMUnreachable, match="2 of 2 files"):
        classify_records(db, config, client, output=tmp_path)
    assert len(client.calls) == 1
    first = db.get_file(rec1.path)
    second = db.get_file(rec2.path)
    assert first.ai is None
    assert second.ai is None
    db.close()


def test_model_is_tried_three_times_before_classification_fails(tmp_path: Path, monkeypatch):
    import partition_auditor.classifier as classifier_mod

    sleeps: list[float] = []
    monkeypatch.setattr(classifier_mod.time, "sleep", lambda s: sleeps.append(s))
    rec = make_record(path=r"D:\a.txt", rel_path="a.txt", name="a.txt", ext="txt", quick_hash="a", size=1)
    db = _store(tmp_path, rec)
    client = FakeClient([LLMUnreachable("refused")] * 5)
    config = ClassifierConfig(batch_size=1, max_retries=2, retry_backoff=0.5)
    with pytest.raises(LLMUnreachable, match="after 3 attempts"):
        classify_records(db, config, client, output=tmp_path)
    assert len(client.calls) == 3
    assert sleeps == [0.5, 1.0]
    assert db.get_file(rec.path).ai is None
    db.close()


def test_scan_fails_and_stays_resumable_when_the_model_client_is_unreachable(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    (source / "a.txt").write_text("hello a", encoding="utf-8")
    (source / "b.txt").write_text("hello b", encoding="utf-8")

    class DeadClient:
        def complete(self, *, model, messages, timeout):
            raise LLMUnreachable("connection refused")

    config = ClassifierConfig(max_retries=0, retry_backoff=0)
    with pytest.raises(LLMUnreachable):
        run_scan(source, tmp_path / "out", enable_ai=True, ai_config=config, ai_client=DeadClient())
    with Database(tmp_path / "out" / "database" / "file_audit.sqlite") as db:
        assert db.get_meta("scan_status") == "interrupted"
        assert db.get_meta("scan_finished") is None


def test_check_endpoint_is_tried_three_times_then_raises(tmp_path: Path, monkeypatch):
    import partition_auditor.classifier as classifier_mod

    calls = {"n": 0}
    sleeps: list[float] = []

    def fake_list_models(config, *, timeout=None):
        calls["n"] += 1
        raise LLMUnreachable("connection refused")

    monkeypatch.setattr(classifier_mod, "list_models", fake_list_models)
    monkeypatch.setattr(classifier_mod.time, "sleep", lambda s: sleeps.append(s))
    with pytest.raises(LLMUnreachable) as caught:
        check_endpoint(ClassifierConfig(retry_backoff=0.5))
    assert calls["n"] == 3
    assert sleeps == [0.5, 1.0]
    assert "after 3 attempts" in str(caught.value)
    assert "--no-ai" in str(caught.value)


def test_check_endpoint_passes_on_the_second_try(monkeypatch):
    import partition_auditor.classifier as classifier_mod

    calls = {"n": 0}

    def fake_list_models(config, *, timeout=None):
        calls["n"] += 1
        if calls["n"] == 1:
            raise LLMUnreachable("connection refused")
        return ["qwen3-4b"]

    monkeypatch.setattr(classifier_mod, "list_models", fake_list_models)
    monkeypatch.setattr(classifier_mod.time, "sleep", lambda s: None)
    check_endpoint(ClassifierConfig())
    assert calls["n"] == 2


class _ProbeClient:
    """Answers the start-up test request, or raises `errors[model]` for that model."""

    def __init__(self, errors=None):
        self.errors = errors or {}
        self.models: list[str] = []

    def complete(self, *, model, messages, timeout):
        self.models.append(model)
        if model in self.errors:
            raise self.errors[model]
        return '{"ok": true}'


def test_check_endpoint_stops_when_a_model_refuses_the_test_request(monkeypatch):
    # GNAI's GPT models refuse temperature 0 with HTTP 400. Without this check every
    # batch was split down to single files and all of them ended up REVIEW.
    import partition_auditor.classifier as classifier_mod

    monkeypatch.setattr(classifier_mod, "list_models", lambda config, *, timeout=None: [])
    refusal = LLMRequestRejected("HTTP Error 400: 'temperature' does not support 0.0 with this model")
    client = _ProbeClient({"gpt-x": refusal})
    with pytest.raises(LLMUnreachable) as caught:
        check_endpoint(ClassifierConfig(model_pass1="small", model_pass2="gpt-x"), client=client)
    assert client.models == ["small", "gpt-x"]
    assert "gpt-x" in str(caught.value)
    assert "temperature" in str(caught.value)


def test_check_endpoint_lets_a_slow_first_answer_through(monkeypatch):
    # A model that is still loading may miss the timeout; the batch retries handle that.
    import partition_auditor.classifier as classifier_mod

    monkeypatch.setattr(classifier_mod, "list_models", lambda config, *, timeout=None: [])
    client = _ProbeClient({"same": LLMTimeout("no answer within 60 s")})
    check_endpoint(ClassifierConfig(model_pass1="same", model_pass2="same"), client=client)
    assert client.models == ["same"]


def test_scan_with_ai_enabled_does_not_touch_the_output_when_the_endpoint_is_down(tmp_path: Path, monkeypatch):
    import partition_auditor.classifier as classifier_mod

    def fake_list_models(config, *, timeout=None):
        raise LLMUnreachable("connection refused")

    monkeypatch.setattr(classifier_mod, "list_models", fake_list_models)
    monkeypatch.setattr(classifier_mod.time, "sleep", lambda s: None)
    source = tmp_path / "part"
    source.mkdir()
    (source / "a.txt").write_text("hello", encoding="utf-8")
    out = tmp_path / "out"
    with pytest.raises(LLMUnreachable):
        run_scan(source, out, enable_ai=True, ai_config=ClassifierConfig())
    assert not out.exists()


def test_scan_without_ai_never_probes_the_endpoint(tmp_path: Path, monkeypatch):
    import partition_auditor.classifier as classifier_mod

    def boom(*args, **kwargs):
        raise AssertionError("the endpoint must not be probed without AI")

    monkeypatch.setattr(classifier_mod, "list_models", boom)
    source = tmp_path / "part"
    source.mkdir()
    (source / "a.txt").write_text("hello", encoding="utf-8")
    summary = run_scan(source, tmp_path / "out", enable_ai=False, mode="fast")
    assert summary.files == 1


def test_scan_with_ai_disabled_still_flags_a_rar(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    (source / "photos.rar").write_bytes(b"Rar!\x1a\x07")
    (source / "note.txt").write_text("hello", encoding="utf-8")
    summary = run_scan(source, tmp_path / "out", enable_ai=False)
    with Database(summary.database) as db:
        rar = db.get_file(str(source / "photos.rar"))
        assert rar is not None
        assert rar.verdict == "REVIEW"
        assert rar.list_ == "1"
        assert rar.extraction_status == "metadata_only"
        assert MANUAL_REVIEW_REASON in rar.reasons
        note = db.get_file(str(source / "note.txt"))
        assert note is not None
        assert note.list_ == "1"
        assert note.verdict == "REVIEW"


def test_files_the_engine_decides_without_the_model_are_not_sent(tmp_path: Path):
    system = make_record(
        path=r"D:\Windows\System32\catroot2\edb.log",
        rel_path="Windows/System32/catroot2/edb.log",
        name="edb.log",
        ext="log",
        size=4,
    )
    note = make_record(path=r"D:\notes.txt", rel_path="notes.txt", name="notes.txt", ext="txt", size=4)
    db = _store(tmp_path, system, note)
    client = FakeClient([_response([_payload(note.path, confidence=0.97)])])
    classify_records(db, ClassifierConfig(pass1_keep=0.85), client, output=tmp_path, skip_paths={system.path})
    sent = json.loads(client.calls[0]["messages"][1]["content"])["files"]
    assert [item["path"] for item in sent] == [note.path]
    db.close()


def test_file_prompt_carries_the_folder_roles():
    from partition_auditor.classifier import PROMPT_VERSION, build_messages

    rec = make_record(path=r"D:\Trip\a.dat", rel_path="Trip/a.dat", name="a.dat", ext="dat", size=1)
    rec.evidence["folder_role"] = {"role": "user_content", "what": "trip photos", "named_unique": True}
    rec.evidence["ancestor_roles"] = [{"path": "D:\\", "role": "mixed", "what": "old system disk"}]
    messages = build_messages([rec], pass_no=1, siblings={})
    item = json.loads(messages[1]["content"])["files"][0]
    assert item["folder_role"]["named_unique"] is True
    assert item["ancestor_roles"][0]["role"] == "mixed"
    assert "folder_role" in messages[0]["content"]
    assert PROMPT_VERSION == 2


def test_answers_come_back_in_batch_order():
    results = [(batch, result()) for batch, result in _in_order(lambda batch: batch * 10, [1, 2, 3, 4, 5], workers=2)]
    assert results == [(1, 10), (2, 20), (3, 30), (4, 40), (5, 50)]


def test_several_batches_are_in_flight_at_once(tmp_path: Path):
    records = [
        make_record(path=f"D:\\n{i}.txt", rel_path=f"n{i}.txt", name=f"n{i}.txt", ext="txt", size=4) for i in range(6)
    ]
    db = _store(tmp_path, *records)
    together = threading.Barrier(3, timeout=5)  # passes only when three requests wait at once
    lock = threading.Lock()
    running = peak = 0

    class Concurrent:
        def complete(self, *, model, messages, timeout):
            nonlocal running, peak
            with lock:
                running += 1
                peak = max(peak, running)
            try:
                together.wait()
                path = json.loads(messages[1]["content"])["files"][0]["path"]
                return _response([_payload(path, confidence=0.97)])
            finally:
                with lock:
                    running -= 1

    writers = set()
    upsert = db.upsert_file

    def recording(rec):
        writers.add(threading.current_thread().name)
        upsert(rec)

    db.upsert_file = recording
    classify_records(db, ClassifierConfig(batch_size=1, parallel_requests=3), Concurrent())
    assert peak == 3
    assert writers == {threading.main_thread().name}
    assert all(rec.ai and rec.ai.get("complete") for rec in db.iter_files() if not rec.is_dir)
    db.close()


def test_a_busy_server_is_given_the_time_it_asks_for(tmp_path: Path, monkeypatch):
    note = make_record(path=r"D:\note.txt", rel_path="note.txt", name="note.txt", ext="txt", size=4)
    db = _store(tmp_path, note)
    waits = []
    monkeypatch.setattr("partition_auditor.classifier.time.sleep", waits.append)

    class Busy:
        calls = 0

        def complete(self, *, model, messages, timeout):
            Busy.calls += 1
            if Busy.calls == 1:
                raise LLMUnreachable("HTTP Error 429: Too Many Requests", retry_after=7)
            return _response([_payload(note.path, confidence=0.97)])

    classify_records(db, ClassifierConfig(retry_backoff=1.0), Busy())
    assert waits == [7]
    db.close()


@pytest.mark.parametrize(
    ("code", "header", "expected"),
    [(429, "7", 7.0), (503, " 12 ", 12.0), (503, "Wed, 21 Oct 2026 07:28:00 GMT", None), (500, "7", None)],
)
def test_the_client_passes_on_how_long_a_busy_server_asks_to_wait(monkeypatch, code, header, expected):
    import urllib.error
    import urllib.request

    from partition_auditor.classifier import UrllibChatClient

    def busy(request, timeout=None):
        raise urllib.error.HTTPError(request.full_url, code, "Busy", {"Retry-After": header}, None)

    monkeypatch.setattr(urllib.request, "urlopen", busy)
    client = UrllibChatClient(ClassifierConfig(base_url="http://model.example/v1"))
    with pytest.raises(LLMUnreachable) as caught:
        client.complete(model="m", messages=[{"role": "user", "content": "x"}], timeout=5)
    assert caught.value.retry_after == expected


def test_every_request_is_counted_with_its_failure_and_phase():
    class Flaky:
        calls = 0

        def complete(self, *, model, messages, timeout):
            Flaky.calls += 1
            if Flaky.calls == 1:
                raise LLMTimeout("no answer within 1 s")
            return "{}"

    stats = RequestStats()
    client = MeasuredClient(Flaky(), stats)
    stats.phase = "folders"
    with pytest.raises(LLMTimeout):
        client.complete(model="m1", messages=[], timeout=1)
    stats.phase = "classify"
    client.complete(model="m1", messages=[], timeout=1)
    public = stats.public()
    assert public["requests"] == 2
    assert public["failed"] == {"LLMTimeout": 1}
    assert public["by_model"] == {"m1": 2}
    assert public["by_phase"] == {"folders": 1, "classify": 1}
    assert public["seconds"] >= 0 and public["slowest_s"] >= 0
