"""The extensions list of /api/files and the cap on `limit`."""

from __future__ import annotations

from pathlib import Path

from partition_auditor.db import Database
from partition_auditor.models import make_record
from partition_auditor.ui import query_files


def _audit(tmp_path: Path, extra: int = 0) -> Path:
    def rec(rel: str, ext: str, **fields):
        return make_record(path="D:\\" + rel.replace("/", "\\"), rel_path=rel, name=rel.rsplit("/", 1)[-1], ext=ext,
                           **fields)

    output = tmp_path / "audit"
    rows = [
        rec("A/one.pdf", "pdf", size=1, list_="1", verdict="KEEP"),
        rec("A/two.PDF", "PDF", size=1, list_="1", verdict="KEEP"),
        rec("A/three.pdf", ".pdf", size=1, list_="1", verdict="REVIEW"),
        rec("B/x.txt", "txt", size=1, list_="1", verdict="REVIEW"),
        rec("B/y.txt", "txt", size=1, list_="1", verdict="KEEP"),
        rec("B/a.doc", "doc", size=1, list_="1", verdict="KEEP"),
        rec("B/Makefile", "", size=1, list_="1", verdict="KEEP"),
        rec("T/z.tmp", "tmp", size=1, list_="2", verdict="DELETE"),
        make_record(path="D:\\A.d", rel_path="A.d", name="A.d", ext="d", is_dir=True),
    ]
    rows += [rec(f"M/f{i}.e{i:03d}", f"e{i:03d}", size=1, list_="1") for i in range(extra)]
    with Database(output / "database" / "file_audit.sqlite") as db:
        db.upsert_files(rows)
    return output


def test_extensions_are_counted_lower_case_sorted_and_skip_missing(tmp_path: Path):
    page = query_files(_audit(tmp_path), {"list": ["1"]})
    assert page["extensions"] == [
        {"ext": "pdf", "count": 3}, {"ext": "txt", "count": 2}, {"ext": "doc", "count": 1},
    ]


def test_extensions_ignore_the_ext_filter_but_follow_the_others(tmp_path: Path):
    output = _audit(tmp_path)
    page = query_files(output, {"list": ["1"], "ext": ["txt"], "verdict": ["KEEP"]})
    assert [f["name"] for f in page["files"]] == ["y.txt"]
    assert page["extensions"] == [{"ext": "pdf", "count": 2}, {"ext": "doc", "count": 1}, {"ext": "txt", "count": 1}]
    assert query_files(output, {"list": ["2"]})["extensions"] == [{"ext": "tmp", "count": 1}]


def test_extensions_are_capped_at_200_and_skipped_for_paths_only(tmp_path: Path):
    output = _audit(tmp_path, extra=250)
    assert len(query_files(output, {"list": ["1"]})["extensions"]) == 200
    assert query_files(output, {"list": ["1"], "paths_only": ["1"]})["extensions"] == []


def test_limit_is_capped_at_500_and_never_raises(tmp_path: Path):
    output = _audit(tmp_path, extra=600)
    assert len(query_files(output, {"list": ["1"], "limit": ["100000"]})["files"]) == 500
    assert query_files(output, {"list": ["1"], "limit": ["100000"]})["limit"] == 500
    assert len(query_files(output, {"list": ["1"], "limit": ["abc"]})["files"]) > 500  # old default: no limit
    assert query_files(output, {"list": ["1"], "limit": ["-5"]})["files"] == []


def test_the_ext_filter_matches_the_same_names_the_extension_list_counts(tmp_path: Path):
    output = _audit(tmp_path)
    names = sorted(f["name"] for f in query_files(output, {"list": ["1"], "ext": ["pdf"]})["files"])
    assert names == ["one.pdf", "three.pdf", "two.PDF"]
    assert len(query_files(output, {"list": ["1"], "ext": [".PDF"]})["files"]) == 3


def test_marked_count_ignores_the_owner_filter_but_follows_the_others(tmp_path: Path):
    output = _audit(tmp_path)
    paths = {f["name"]: f["path"] for f in query_files(output, {"list": ["all"]})["files"]}
    with Database(output / "database" / "file_audit.sqlite") as db:
        db.set_owner_decisions([paths["one.pdf"], paths["x.txt"], paths["z.tmp"]], "keep")
    page = query_files(output, {"list": ["1"], "owner": ["none"]})
    assert page["marked_count"] == 2
    assert query_files(output, {"list": ["1"], "verdict": ["KEEP"]})["marked_count"] == 1
    assert query_files(output, {"list": ["1"], "ext": ["txt"]})["marked_count"] == 1
