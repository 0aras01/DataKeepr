"""Jev folder labels (jev.py). The SDK is only imported for its error types; no network."""

from pathlib import Path
from types import SimpleNamespace

import httpx2
import pytest

typesafe = pytest.importorskip("typesafe_sdk")
from partition_auditor.classifier import (
    ClassifierConfig,
    LLMRequestRejected,
    LLMTimeout,
    LLMUnreachable,
)
from partition_auditor.db import Database
from partition_auditor.folders import run_folder_pass
from partition_auditor.jev import JevFolderClient, check_jev
from partition_auditor.models import make_record


def _rec(rel: str, *, is_dir: bool = False):
    name = rel.rsplit("/", 1)[-1]
    ext = "" if is_dir or "." not in name else name.rsplit(".", 1)[-1].casefold()
    return make_record(path="D:\\" + rel.replace("/", "\\"), rel_path=rel, name=name, ext=ext, size=5, is_dir=is_dir)


def _db(tmp_path: Path, *records) -> Database:
    db = Database(tmp_path / "audit.sqlite")
    db.open()
    for rec in records:
        db.upsert_file(rec)
    return db


class FakeJev:
    """Stands in for TypeSafeClient: answers the "role" question per folder path."""

    def __init__(
        self, roles: dict[str, str], *, error: Exception | None = None, confidence: float | None = None,
        probabilities: dict | None = None,
    ) -> None:
        self.roles = roles
        self.error = error
        self.confidence = confidence
        self.probabilities = probabilities
        self.calls: list[dict] = []

    def system_one(self, *, state, questions, model=None, timeout=None):
        if self.error is not None:
            raise self.error
        self.calls.append({"state": state, "questions": questions, "model": model, "timeout": timeout})
        answer = self.roles.get(state["path"])
        if not answer:
            choices = {}
        else:
            extra = {}
            if self.confidence is not None:
                extra["confidence"] = self.confidence
            if self.probabilities is not None:
                extra["probabilities"] = self.probabilities
            choices = {"role": SimpleNamespace(choice=answer, **extra)}
        return SimpleNamespace(choices=choices)


def _jev_config(**overrides) -> ClassifierConfig:
    return ClassifierConfig(folder_provider="jev", model_jev="jev-1", max_retries=0, retry_backoff=0, **overrides)


def _role(db, path: str) -> dict:
    rec = db.get_file(path)
    assert rec is not None
    return rec.evidence


def test_jev_folder_pass_stores_roles_and_reuses_the_cache(tmp_path: Path):
    photo = _rec("Trip/IMG_1.jpg")
    build = _rec("Build/out.bin")
    db = _db(tmp_path, photo, build)
    fake = FakeJev({"D:\\Trip": "user_content", "D:\\Build": "reproducible"})
    config = _jev_config()
    assert run_folder_pass(db, config, JevFolderClient(config, sdk=fake)) == (2, 2)
    assert _role(db, photo.path)["folder_role"] == {
        "role": "user_content",
        "what": "",
        "named_unique": False,
        "confidence": None,
        "probabilities": None,
    }
    assert _role(db, build.path)["folder_role"]["role"] == "reproducible"
    assert [call["model"] for call in fake.calls] == ["jev-1", "jev-1"]
    assert sorted(call["state"]["path"] for call in fake.calls) == ["D:\\Build", "D:\\Trip"]
    question = fake.calls[0]["questions"]["role"]
    assert set(question.criteria) == {"user_content", "reproducible", "mixed", "unknown"}
    assert "old Windows drive" in question.instructions
    assert run_folder_pass(db, config, JevFolderClient(config, sdk=FakeJev({}, error=AssertionError("no ask")))) == (
        2,
        2,
    )  # cached under the Jev model id; the folders are not asked again
    db.close()


def test_jev_confidence_and_probabilities_survive_pass_and_cache(tmp_path: Path):
    photo = _rec("Trip/IMG_1.jpg")
    build = _rec("Build/out.bin")
    db = _db(tmp_path, photo, build)
    fake = FakeJev(
        {"D:\\Trip": "user_content", "D:\\Build": "reproducible"},
        confidence=0.93,
        probabilities={"user_content": 0.05, "reproducible": 0.93, "mixed": 0.01, "unknown": 0.01},
    )
    config = _jev_config()
    run_folder_pass(db, config, JevFolderClient(config, sdk=fake))
    assert _role(db, build.path)["folder_role"]["confidence"] == 0.93
    assert _role(db, build.path)["folder_role"]["probabilities"] == {
        "user_content": 0.05,
        "reproducible": 0.93,
        "mixed": 0.01,
        "unknown": 0.01,
    }
    # A second run on the same audit reads the cache and keeps both values.
    assert run_folder_pass(db, config, JevFolderClient(config, sdk=FakeJev({}, error=AssertionError("no ask")))) == (
        2,
        2,
    )
    assert _role(db, build.path)["folder_role"]["confidence"] == 0.93
    assert _role(db, build.path)["folder_role"]["probabilities"]["reproducible"] == 0.93
    db.close()


@pytest.mark.parametrize(
    "confidence",
    [None, "high", -0.1, 1.01, True],  # missing / non-numeric / out of range / bool
)
def test_a_missing_or_bad_confidence_becomes_none(tmp_path: Path, confidence):
    rec = _rec("A/x.dat")
    db = _db(tmp_path, rec)
    kwargs = {} if confidence is None else {"confidence": confidence}
    run_folder_pass(db, _jev_config(), JevFolderClient(_jev_config(), sdk=FakeJev({"D:\\A": "reproducible"}, **kwargs)))
    assert _role(db, rec.path)["folder_role"]["confidence"] is None
    db.close()


def test_unanswered_or_unknown_choices_leave_no_role(tmp_path: Path):
    good = _rec("A/x.dat")
    blank = _rec("B/y.dat")
    bogus = _rec("C/z.dat")
    db = _db(tmp_path, good, blank, bogus)
    fake = FakeJev({"D:\\B": "unknown", "D:\\C": "personal"})  # A gets no answer; "personal" is not one of the labels
    config = _jev_config()
    assert run_folder_pass(db, config, JevFolderClient(config, sdk=fake)) == (1, 3)
    assert "folder_role" not in _role(db, good.path)
    assert _role(db, blank.path)["folder_role"]["role"] == "unknown"
    assert "folder_role" not in _role(db, bogus.path)
    db.close()


def test_sdk_errors_map_to_the_classifier_errors():
    config = _jev_config()
    from partition_auditor.folders import folder_messages

    messages = folder_messages([{"path": "D:\\X", "files": [], "more_files": 0, "extension_counts": {}, "subfolders": [], "more_subfolders": 0}])
    cases = [
        (typesafe.TypeSafeAPITimeoutError(30), LLMTimeout),
        (typesafe.TypeSafeBadRequestError(400, {"detail": "too long"}, httpx2.Headers()), LLMRequestRejected),
        (typesafe.TypeSafeUnprocessableEntityError(422, None, httpx2.Headers()), LLMRequestRejected),
        (
            typesafe.TypeSafeRateLimitError(429, None, httpx2.Headers({"retry-after": "3"})),
            LLMUnreachable,
        ),
        (typesafe.TypeSafeAuthenticationError(401, None, httpx2.Headers()), LLMUnreachable),
        (typesafe.TypeSafeAPIConnectionError("connection refused"), LLMUnreachable),
    ]
    for error, expected in cases:
        client = JevFolderClient(config, sdk=FakeJev({}, error=error))
        with pytest.raises(expected) as excinfo:
            client.complete(model="jev-1", messages=messages, timeout=5)
        if isinstance(error, typesafe.TypeSafeRateLimitError):
            assert excinfo.value.retry_after == 3.0
        if isinstance(error, typesafe.TypeSafeAuthenticationError):
            assert "TYPESAFE_API_KEY" in str(excinfo.value)


def test_only_folder_batches_are_answered():
    client = JevFolderClient(_jev_config(), sdk=FakeJev({}))
    with pytest.raises(LLMRequestRejected):
        client.complete(model="jev-1", messages=[{"role": "user", "content": '{"files": []}'}], timeout=5)


def test_check_jev_passes_on_an_answer_and_names_the_key_on_failure():
    config = _jev_config()
    fake = FakeJev({"C:\\Users\\owner\\Documents\\Probe": "mixed"})
    check_jev(config, JevFolderClient(config, sdk=fake))  # must not raise
    assert len(fake.calls) == 1
    broken = JevFolderClient(config, sdk=FakeJev({}, error=typesafe.TypeSafeAuthenticationError(401, None, httpx2.Headers())))
    with pytest.raises(LLMUnreachable, match="TYPESAFE_API_KEY"):
        check_jev(config, broken)
    silent = JevFolderClient(config, sdk=FakeJev({}))  # the server answers without a role
    with pytest.raises(LLMUnreachable, match="did not answer"):
        check_jev(config, silent)


def test_scan_labels_folders_with_jev_and_files_with_the_chat_client(tmp_path: Path):
    import json

    from partition_auditor.controller import run_scan
    from tests.test_classifier import _payload

    source = tmp_path / "part"
    (source / "Photos").mkdir(parents=True)
    (source / "Photos" / "trip.dat").write_bytes(b"\x00\x01raw")
    bodies: list[str] = []

    class Chat:
        def complete(self, *, model, messages, timeout):
            bodies.append("files" if "files" in json.loads(messages[1]["content"]) else "other")
            files = json.loads(messages[1]["content"])["files"]
            results = [
                _payload(item["path"], verdict="DELETE", confidence=0.99, category="cache") for item in files
            ]
            return json.dumps({"results": results})

    class AnyFolder:
        """Answers every folder batch item with the same role, whatever its path."""

        def __init__(self) -> None:
            self.calls: list[dict] = []

        def system_one(self, *, state, questions, model=None, timeout=None):
            self.calls.append({"state": state, "questions": questions, "model": model, "timeout": timeout})
            return SimpleNamespace(choices={"role": SimpleNamespace(choice="reproducible")})

    fake = AnyFolder()
    config = ClassifierConfig(folder_provider="jev", model_jev="jev-1", max_retries=0, retry_backoff=0)
    run_scan(
        source,
        tmp_path / "out",
        enable_ai=True,
        ai_client=Chat(),
        jev_client=JevFolderClient(config, sdk=fake),
        ai_config=config,
    )
    assert bodies == ["files"]  # the chat client was never asked about folders
    with Database(tmp_path / "out" / "database" / "file_audit.sqlite") as db:
        rec = next(r for r in db.iter_files() if r.name == "trip.dat")
    assert rec.evidence["folder_role"]["role"] == "reproducible"


def test_folder_provider_must_be_chat_or_jev():
    with pytest.raises(ValueError, match="folder_provider"):
        ClassifierConfig(folder_provider="gpt")
    assert ClassifierConfig(folder_provider=" JEV ").folder_provider == "jev"
    assert ClassifierConfig().folder_provider == "chat"


def test_scan_page_accepts_and_validates_the_provider(tmp_path: Path):
    from partition_auditor.scan_session import ScanRequestError, parse_scan_settings

    settings = parse_scan_settings({"source": "D:\\", "folder_provider": "Jev "}, default_output=tmp_path)
    assert settings.folder_provider == "jev"
    assert settings.public()["folder_provider"] == "jev"
    assert parse_scan_settings({"source": "D:\\"}, default_output=tmp_path).folder_provider == "chat"
    with pytest.raises(ScanRequestError, match="folder_provider"):
        parse_scan_settings({"source": "D:\\", "folder_provider": "gpt"}, default_output=tmp_path)


def test_rules_file_can_save_the_provider(tmp_path: Path):
    from partition_auditor.classifier import config_from_rules

    rules = tmp_path / "rules.yaml"
    rules.write_text("models:\n  pass1: a\n  pass2: b\n  jev: jev-2\nfolder_provider: jev\n", encoding="utf-8")
    config = config_from_rules(rules)
    assert (config.folder_provider, config.model_jev) == ("jev", "jev-2")


def test_the_page_takes_the_jev_model_and_keeps_the_key_off_the_page(tmp_path: Path):
    from partition_auditor.scan_session import parse_scan_settings

    settings = parse_scan_settings(
        {"source": "D:\\", "jev_model": "jev-2", "jev_api_key": "tsk-123"},
        default_output=tmp_path,
    )
    assert settings.jev_model == "jev-2"
    assert settings.jev_api_key == "tsk-123"
    assert settings.public()["jev_model"] == "jev-2"
    assert "jev_api_key" not in settings.public()
    assert "tsk-123" not in str(settings.public())
    assert parse_scan_settings({"source": "D:\\"}, default_output=tmp_path).jev_model is None
