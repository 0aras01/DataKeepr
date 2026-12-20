"""The folder view: totals per child folder, and the `under` filter, which compares folder names as text."""

from __future__ import annotations

import urllib.parse
from pathlib import Path

from partition_auditor.controller import run_scan
from partition_auditor.db import Database
from partition_auditor.models import make_record
from partition_auditor.ui import make_server, query_files, query_folders
from tests.test_scan_ui import _request, _served


def test_the_folder_view_totals_each_child_folder(tmp_path: Path):
    source = tmp_path / "part"
    files = {
        "Users/Jan/Zdjęcia/a.jpg": 10,
        "Users/Jan/Zdjęcia/b.jpg": 20,
        "Users/Jan/Zdjęcia2/c.jpg": 40,
        "Users/Jan/50%_off/d.txt": 5,
        "Users/Jan/top.txt": 1,
    }
    for rel, size in files.items():
        (source / rel).parent.mkdir(parents=True, exist_ok=True)
        (source / rel).write_bytes(b"x" * size)
    output = tmp_path / "audit"
    run_scan(source, output, enable_ai=False)
    view = query_folders(output, {"list": ["all"], "parent": ["Users/Jan"]})
    by_name = {row["name"]: row for row in view["folders"]}
    assert set(by_name) == {"Zdjęcia", "Zdjęcia2", "50%_off"}
    assert (by_name["Zdjęcia"]["files"], by_name["Zdjęcia"]["size"]) == (2, 30)
    assert view["here"] == {"files": 1, "size": 1}
    assert query_folders(output, {"list": ["all"], "parent": ["Users/Jan/50%_off"]})["here"]["files"] == 1
    assert query_files(output, {"list": ["all"], "under": ["Users/Jan/Zdjęcia"]})["total"] == 2


def _audit(tmp_path: Path) -> Path:
    def rec(rel: str, size: int, list_: str, verdict: str):
        name = rel.rsplit("/", 1)[-1]
        return make_record(path="D:\\" + rel.replace("/", "\\"), rel_path=rel, name=name, ext=name.rsplit(".", 1)[-1],
                           size=size, list_=list_, verdict=verdict)

    def folder(rel: str):
        return make_record(path="D:\\" + rel.replace("/", "\\"), rel_path=rel, name=rel.rsplit("/", 1)[-1], ext="",
                           is_dir=True)

    output = tmp_path / "audit"
    with Database(output / "database" / "file_audit.sqlite") as db:
        db.upsert_files([
            folder("Users"),
            folder("Users/Jan"),
            folder("Users/Jan/Zdjęcia"),
            rec("Users/Jan/Zdjęcia/a.jpg", 10, "1", "KEEP"),
            rec("Users/Jan/Zdjęcia/b.jpg", 20, "1", "REVIEW"),
            rec("Users/Jan/Zdjęcia2/c.jpg", 40, "2", "DELETE"),
            rec("Users/Jan/50%_off/d.txt", 5, "1", "REVIEW"),
            rec("Users/Jan/50x-off/e.txt", 6, "1", "REVIEW"),  # the LIKE pattern '50%_off' matches this name
            rec("Users/Jan/top.txt", 1, "1", "KEEP"),
            rec("Users/Ewa/f.txt", 3, "1", "REVIEW"),
            rec("root.txt", 2, "1", "KEEP"),
        ])
        db.set_owner_decisions(["D:\\Users\\Jan\\Zdjęcia\\a.jpg"], "keep")
        db.set_owner_decisions(["D:\\Users\\Jan\\Zdjęcia\\b.jpg"], "discard")
    return output


def test_each_folder_row_has_its_verdicts_and_marks_and_the_largest_comes_first(tmp_path: Path):
    output = _audit(tmp_path)
    view = query_folders(output, {"list": ["all"], "parent": ["Users/Jan"]})
    assert view["parent"] == "Users/Jan"
    assert [row["name"] for row in view["folders"]] == ["Zdjęcia2", "Zdjęcia", "50x-off", "50%_off"]
    assert view["folders"][1] == {
        "name": "Zdjęcia",
        "path": "Users/Jan/Zdjęcia",
        "files": 2,
        "size": 30,
        "counts": {"KEEP": 1, "REVIEW": 1, "DELETE": 0},
        "owner_counts": {"keep": 1, "discard": 1},
    }
    assert view["here"] == {"files": 1, "size": 1}  # the folder records themselves are not files
    root = query_folders(output, {"list": ["all"]})
    assert ([row["name"] for row in root["folders"]], root["here"]) == (["Users"], {"files": 1, "size": 2})
    assert query_folders(output, {"list": ["all"], "parent": ["/Users/Jan/"]})["folders"] == view["folders"]


def test_the_folder_totals_add_up_to_the_list_whatever_the_filters(tmp_path: Path):
    output = _audit(tmp_path)
    for filters in (
        {"list": ["all"]},
        {"list": ["1"]},
        {"list": ["all"], "verdict": ["REVIEW"]},
        {"list": ["all"], "verdict": ["REVIEW"], "group": ["no reason recorded"]},
        {"list": ["all"], "owner": ["keep"]},
        {"list": ["all"], "q": ["jpg"]},
    ):
        view = query_folders(output, {**filters, "parent": ["Users/Jan"]})
        listed = query_files(output, {**filters, "under": ["Users/Jan"]})
        rows = [*view["folders"], view["here"]]
        totals = (sum(row["files"] for row in rows), sum(row["size"] for row in rows))
        assert totals == (listed["total"], listed["total_size"]), filters


def test_folder_names_are_compared_as_text(tmp_path: Path):
    output = _audit(tmp_path)

    def names(under: str) -> list[str]:
        return sorted(row["name"] for row in query_files(output, {"list": ["all"], "under": [under]})["files"])

    assert names("Users/Jan/50%_off") == ["d.txt"]  # not a LIKE pattern, so 50x-off stays out
    assert names("Users/Jan/50") == []  # the start of a name is not a folder
    assert names("Users/Jan/Zdjęcia") == ["a.jpg", "b.jpg"]  # Zdjęcia2 stays out
    assert names("/Users/Jan/Zdjęcia/") == ["a.jpg", "b.jpg"]
    assert len(names("")) == 8
    view = query_folders(output, {"list": ["all"], "parent": ["Users/Jan/50%_off"]})
    assert (view["folders"], view["here"]) == ([], {"files": 1, "size": 5})


def test_the_folders_endpoint_takes_the_same_filters_as_the_files(tmp_path: Path):
    output = _audit(tmp_path)
    with _served(make_server(output, 0)) as server:
        code, view = _request(server, "GET", "/api/folders?list=all&parent=" + urllib.parse.quote("Users/Jan"))
        assert code == 200
        assert set(view) == {"parent", "folders", "here", "no_scan"}
        assert len(view["folders"]) == 4
        _code, view = _request(server, "GET", "/api/folders?list=all&verdict=DELETE&parent=Users/Jan")
        assert ([row["name"] for row in view["folders"]], view["here"]) == (["Zdjęcia2"], {"files": 0, "size": 0})
        query = "/api/folders?list=all&owner=keep&parent=" + urllib.parse.quote("Users/Jan/Zdjęcia")
        assert _request(server, "GET", query)[1]["here"] == {"files": 1, "size": 10}
        _code, page = _request(server, "GET", "/api/files?list=all&under=" + urllib.parse.quote("Users/Jan/50%_off"))
        assert [row["name"] for row in page["files"]] == ["d.txt"]
        assert _request(server, "GET", "/api/folders", headers={"Origin": "http://evil.example"})[0] == 403


def test_an_output_without_a_scan_gets_an_empty_folder_view(tmp_path: Path):
    empty = tmp_path / "no-scan-here"
    empty.mkdir()
    assert query_folders(empty, {"parent": ["Users"]}) == {
        "parent": "Users",
        "folders": [],
        "here": {"files": 0, "size": 0},
        "no_scan": True,
    }
    with _served(make_server(empty, 0)) as server:
        code, view = _request(server, "GET", "/api/folders")
    assert (code, view["no_scan"]) == (200, True)
    assert list(empty.iterdir()) == []


def test_the_page_has_the_folder_view(tmp_path: Path):
    with _served(make_server(tmp_path, 0)) as server:
        _code, page = _request(server, "GET", "/")
    for needed in ('id="folders-card"', 'id="folders-toggle"', 'id="under-crumbs"', 'id="folder-rows"',
                   '"/api/folders?"', 'q.set("under", '):
        assert needed in page
