"""Folder pass (Docs/superpowers/specs/2026-12-18-folder-pass-design.md). No network."""

import json
import threading
from pathlib import Path

import pytest

from partition_auditor.classifier import ClassifierConfig, LLMRequestRejected, LLMUnreachable
from partition_auditor.db import Database
from partition_auditor.folders import folder_inputs, run_folder_pass, validate_folder_answer
from partition_auditor.models import make_record


def _rec(rel: str, *, size: int = 1, is_dir: bool = False, **kwargs):
    name = rel.rsplit("/", 1)[-1]
    ext = "" if is_dir or "." not in name else name.rsplit(".", 1)[-1].casefold()
    path = "D:\\" + rel.replace("/", "\\")
    return make_record(path=path, rel_path=rel, name=name, ext=ext, size=size, is_dir=is_dir, **kwargs)


def _db(tmp_path: Path, *records) -> Database:
    db = Database(tmp_path / "audit.sqlite")
    db.open()
    for rec in records:
        db.upsert_file(rec)
    return db


def test_folder_input_lists_names_with_caps():
    files = [_rec(f"big/f{i:03}.txt", size=i, mtime=1700000000.0) for i in range(160)]
    dirs = [_rec(f"big/sub{i:02}", is_dir=True) for i in range(55)]
    inner = _rec("big/sub00/a.sav")
    item = folder_inputs(files + dirs + [inner], {"big": "D:\\big"})["big"]
    assert item["path"] == "D:\\big"
    assert len(item["files"]) == 150
    assert item["more_files"] == 10
    assert item["files"][0] == {"name": "f000.txt", "size": 0, "modified": "2023-11-14"}
    assert item["extension_counts"] == {"txt": 160}
    assert len(item["subfolders"]) == 50
    assert item["more_subfolders"] == 5
    assert item["subfolders"][0] == {"name": "sub00", "files": 1, "top_extensions": ["sav"]}


def test_folder_answer_validation():
    answer = {
        "path": "D:\\g",
        "role": "reproducible",
        "what": " installed game ",
        "unique": ["Save/", 3, ""],
        "confidence": 0.91,
        "probabilities": {"reproducible": 0.91},
    }
    assert validate_folder_answer(answer, "D:\\g") == {
        "path": "D:\\g",
        "role": "reproducible",
        "what": "installed game",
        "unique": ["save"],
        "confidence": 0.91,
        "probabilities": {"reproducible": 0.91},
    }
    assert validate_folder_answer({"path": "D:\\g", "role": "reproducible", "confidence": 1.5}, "D:\\g")["confidence"] is None
    assert validate_folder_answer({"path": "D:\\other", "role": "mixed"}, "D:\\g") is None
    assert validate_folder_answer({"path": "D:\\g", "role": "personal"}, "D:\\g") is None
    assert validate_folder_answer(["not", "a", "dict"], "D:\\g") is None


class FolderClient:
    """Answers every folder with the same role."""

    def __init__(self, *, role: str = "user_content", unique=()) -> None:
        self.role = role
        self.unique = list(unique)
        self.calls: list[str] = []

    def complete(self, *, model, messages, timeout):
        self.calls.append(model)
        folders = json.loads(messages[1]["content"])["folders"]
        results = [
            {"path": item["path"], "role": self.role, "what": "trip photos", "unique": self.unique}
            for item in folders
        ]
        return json.dumps({"results": results})


def test_folder_pass_stores_roles_and_reuses_the_cache(tmp_path: Path):
    photo = _rec("Trip/IMG_1.dat", size=5)
    deep = _rec("Trip/raw/x.dat", size=5)
    raw = _rec("Trip/raw", is_dir=True)
    db = _db(tmp_path, photo, deep, raw)
    client = FolderClient(unique=["IMG_1.dat"])
    config = ClassifierConfig(model_pass2="strong", max_retries=0, retry_backoff=0)
    assert run_folder_pass(db, config, client) == (2, 2)
    assert client.calls == ["strong"]  # both folders fit in one request
    stored = db.get_file(photo.path)
    assert stored.evidence["folder_role"] == {
        "role": "user_content",
        "what": "trip photos",
        "named_unique": True,
        "confidence": None,
        "probabilities": None,
    }
    inner = db.get_file(deep.path)
    assert inner.evidence["folder_role"]["named_unique"] is False
    assert inner.evidence["ancestor_roles"] == [{"path": "D:\\Trip", "role": "user_content", "what": "trip photos"}]
    assert run_folder_pass(db, config, client) == (2, 2)
    assert client.calls == ["strong"]  # unchanged folders come from the cache
    db.close()


def test_skipped_files_do_not_make_their_folder_judged(tmp_path: Path):
    system = _rec("Windows/edb.log")
    db = _db(tmp_path, system)
    client = FolderClient()
    assert run_folder_pass(db, ClassifierConfig(), client, skip_paths={system.path}) == (0, 0)
    assert client.calls == []
    db.close()


def test_unusable_or_refused_folder_answers_leave_no_role(tmp_path: Path):
    first = _rec("A/x.dat")
    second = _rec("B/y.dat")
    db = _db(tmp_path, first, second)

    class Client:
        def __init__(self) -> None:
            self.sizes: list[int] = []

        def complete(self, *, model, messages, timeout):
            folders = json.loads(messages[1]["content"])["folders"]
            self.sizes.append(len(folders))
            if len(folders) > 1:
                raise LLMRequestRejected("HTTP Error 400: context too long")
            if folders[0]["path"] == "D:\\A":
                raise LLMRequestRejected("HTTP Error 400: still too long")
            return json.dumps({"results": [{"path": "D:\\B", "role": "nonsense"}]})

    client = Client()
    assert run_folder_pass(db, ClassifierConfig(max_retries=0, retry_backoff=0), client) == (0, 2)
    assert client.sizes == [2, 1, 1]
    assert "folder_role" not in db.get_file(first.path).evidence
    assert "folder_role" not in db.get_file(second.path).evidence
    db.close()


def test_folder_pass_raises_when_the_endpoint_stops_answering(tmp_path: Path):
    db = _db(tmp_path, _rec("A/x.dat"))

    class Down:
        def complete(self, *, model, messages, timeout):
            raise LLMUnreachable("connection refused")

    with pytest.raises(LLMUnreachable, match="folder pass"):
        run_folder_pass(db, ClassifierConfig(max_retries=1, retry_backoff=0), Down())
    db.close()


def test_scan_runs_the_folder_pass_first_and_files_carry_the_role(tmp_path: Path):
    from partition_auditor.controller import run_scan
    from tests.test_classifier import _payload

    source = tmp_path / "part"
    (source / "Photos").mkdir(parents=True)
    (source / "Photos" / "trip.dat").write_bytes(b"\x00\x01raw")
    kinds: list[str] = []

    class Client:
        def complete(self, *, model, messages, timeout):
            body = json.loads(messages[1]["content"])
            if "folders" in body:
                kinds.append("folders")
                results = [
                    {"path": item["path"], "role": "user_content", "what": "trip notes", "unique": []}
                    for item in body["folders"]
                ]
            else:
                kinds.append("files")
                results = [
                    _payload(item["path"], verdict="DELETE", confidence=0.99, category="cache")
                    for item in body["files"]
                ]
            return json.dumps({"results": results})

    config = ClassifierConfig(max_retries=0, retry_backoff=0)
    run_scan(source, tmp_path / "out", enable_ai=True, ai_client=Client(), ai_config=config)
    assert kinds[0] == "folders"
    assert "files" in kinds
    with Database(tmp_path / "out" / "database" / "file_audit.sqlite") as db:
        rec = next(r for r in db.iter_files() if r.name == "trip.dat")
        assert db.get_meta("folders_judged") == "1"
    assert rec.evidence["folder_role"]["role"] == "user_content"
    assert rec.list_ == "1"
    assert any("folder holds user content (trip notes)" in reason for reason in rec.reasons)
    report = (tmp_path / "out" / "classification.md").read_text(encoding="utf-8")
    assert "Folder pass: 1 of 1 folders got a role" in report


def test_folder_requests_can_run_side_by_side(tmp_path: Path):
    db = _db(tmp_path, *(_rec(f"F{i}/a.dat", size=5) for i in range(15)))  # 15 folders = 3 requests of 5
    together = threading.Barrier(3, timeout=5)  # passes only when three requests wait at once
    answers = FolderClient()

    class Concurrent:
        def complete(self, *, model, messages, timeout):
            together.wait()
            return answers.complete(model=model, messages=messages, timeout=timeout)

    config = ClassifierConfig(max_retries=0, retry_backoff=0, parallel_requests=3)
    assert run_folder_pass(db, config, Concurrent()) == (15, 15)
    db.close()
