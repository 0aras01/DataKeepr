"""Folder pass (Docs/superpowers/specs/2026-12-18-folder-pass-design.md). No network."""

from pathlib import Path

from partition_auditor.db import Database
from partition_auditor.folders import folder_inputs, validate_folder_answer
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
    answer = {"path": "D:\\g", "role": "reproducible", "what": " installed game ", "unique": ["Save/", 3, ""]}
    assert validate_folder_answer(answer, "D:\\g") == {
        "path": "D:\\g",
        "role": "reproducible",
        "what": "installed game",
        "unique": ["save"],
    }
    assert validate_folder_answer({"path": "D:\\other", "role": "mixed"}, "D:\\g") is None
    assert validate_folder_answer({"path": "D:\\g", "role": "personal"}, "D:\\g") is None
    assert validate_folder_answer(["not", "a", "dict"], "D:\\g") is None
