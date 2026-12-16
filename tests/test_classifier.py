"""Two-pass classifier with a fake endpoint. No network."""

import json
from pathlib import Path

from partition_auditor.classifier import (
    ClassifierConfig,
    LLMUnreachable,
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


def test_unreachable_model_is_review_and_can_be_retried(tmp_path: Path):
    path = r"D:\a.txt"
    rec = make_record(path=path, rel_path="a.txt", name="a.txt", ext="txt", quick_hash="u", size=1)
    db = _store(tmp_path, rec)
    client = FakeClient([LLMUnreachable("connection refused"), _response([_payload(path)])])
    config = ClassifierConfig(max_retries=0)
    classify_records(db, config, client, output=tmp_path)
    stored = db.get_file(path)
    assert stored.verdict == "REVIEW"
    assert stored.subcategory == "REVIEW_UNSCANNED"
    assert stored.list_ == "1"
    assert stored.ai["error"] == "unreachable"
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
