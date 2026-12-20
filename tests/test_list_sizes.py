"""Sizes next to the list, verdict and group counts: how much a list holds is what the export needs."""

from __future__ import annotations

from pathlib import Path

from partition_auditor.controller import run_scan
from partition_auditor.db import Database
from partition_auditor.models import make_record
from partition_auditor.ui import make_server, query_files
from tests.test_scan_ui import _request, _served


def test_every_count_carries_its_size(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    for name, size in (("a.txt", 10), ("b.txt", 20), ("c.txt", 30)):
        (source / name).write_bytes(b"x" * size)
    output = tmp_path / "audit"
    run_scan(source, output, enable_ai=False)
    page = query_files(output, {"list": ["all"]})
    assert page["list_sizes"]["all"] == 60
    assert page["total_size"] == 60
    assert sum(page["count_sizes"].values()) == 60


def _audit(tmp_path: Path) -> Path:
    def rec(rel: str, **fields):
        name = rel.rsplit("/", 1)[-1]
        return make_record(path="D:\\" + rel.replace("/", "\\"), rel_path=rel, name=name, ext=name.rsplit(".", 1)[-1],
                           **fields)

    output = tmp_path / "audit"
    with Database(output / "database" / "file_audit.sqlite") as db:
        db.upsert_files([
            rec("Users/Jan/umowa.pdf", size=500, list_="1", verdict="KEEP"),
            rec("Users/Jan/notes.txt", size=40, list_="1", verdict="REVIEW", evidence={"near_threshold": True},
                reasons=["file is older than 2015 — check it"]),
            rec("Users/Jan/a.lnk", size=7, list_="1", verdict="REVIEW", reasons=["a shortcut"],
                ai={"valid": True, "result": {"verdict": "REVIEW"}}),
            rec("Temp/cache.tmp", size=10, list_="2", verdict="DELETE"),
            rec("Windows/odd.dat", size=None, list_="3", verdict="REVIEW"),  # an unknown size counts as 0
            make_record(path="D:\\Users", rel_path="Users", name="Users", ext="", is_dir=True, size=4096),
        ])
    return output


def test_each_list_verdict_and_group_has_its_size(tmp_path: Path):
    page = query_files(_audit(tmp_path), {"list": ["all"]})
    assert page["list_sizes"] == {"1": 547, "2": 10, "3": 0, "near": 40, "all": 557}  # the folder is not a file
    assert page["count_sizes"] == {"KEEP": 500, "REVIEW": 47, "DELETE": 10}
    assert page["group_sizes"] == {"file is older than 2015": 40, "model unsure": 7, "no reason recorded": 0}
    assert page["total_size"] == 557


def test_the_sizes_follow_the_filters_the_way_the_counts_do(tmp_path: Path):
    output = _audit(tmp_path)
    review = query_files(output, {"list": ["1"], "verdict": ["REVIEW"]})
    assert review["count_sizes"] == {"KEEP": 500, "REVIEW": 47}  # the verdict chips count before the verdict filter
    assert review["group_sizes"] == {"file is older than 2015": 40, "model unsure": 7}
    assert review["total_size"] == 47
    one = query_files(output, {"list": ["1"], "verdict": ["REVIEW"], "group": ["model unsure"]})
    assert one["group_sizes"] == review["group_sizes"]  # the group chips keep their sizes while one is chosen
    assert one["total_size"] == 7
    assert query_files(output, {"list": ["2"], "q": ["nothing"]})["list_sizes"] == review["list_sizes"]
    with Database(output / "database" / "file_audit.sqlite") as db:
        assert db.set_owner_decisions(["D:\\Users\\Jan\\umowa.pdf"], "keep") == 1
    marked = query_files(output, {"list": ["all"], "owner": ["keep"]})
    assert (marked["total"], marked["total_size"], marked["count_sizes"]) == (1, 500, {"KEEP": 500})
    others = query_files(output, {"list": ["all"], "owner": ["discard"]})
    assert (others["total"], others["owner_counts"]) == (0, {"keep": 1, "discard": 0, "review_unmarked": 3})  # marks count before it


def test_paths_only_and_an_output_without_a_scan_carry_the_sizes(tmp_path: Path):
    empty = query_files(tmp_path / "no-scan-here", {"list": ["1"]})
    assert empty["no_scan"] is True
    assert empty["list_sizes"] == {"1": 0, "2": 0, "3": 0, "near": 0, "all": 0}
    assert (empty["count_sizes"], empty["group_sizes"], empty["total_size"]) == ({}, {}, 0)
    slim = query_files(_audit(tmp_path), {"list": ["1"], "paths_only": ["1"]})
    assert (slim["total"], slim["total_size"]) == (3, 547)


def test_the_page_shows_the_sizes_next_to_the_counts(tmp_path: Path):
    with _served(make_server(tmp_path, 0)) as server:
        _code, page = _request(server, "GET", "/")
    for wired in ("payload.list_sizes", "payload.count_sizes", "payload.group_sizes"):
        assert wired in page
