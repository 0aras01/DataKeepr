"""Output must never be placed on the scanned partition (FINAL_PLAN.md §2 rule 2)."""

from pathlib import Path

import pytest

from partition_auditor.safety import (
    OutputInsideSource,
    ScanSourceError,
    assert_output_outside_source,
    is_same_or_inside,
)


def test_prefix_lookalike_is_not_inside():
    assert is_same_or_inside("/data/part2/out", "/data/part", sep="/", casefold=False) is False
    assert is_same_or_inside("/data/part/out", "/data/part", sep="/", casefold=False) is True
    assert is_same_or_inside("/data/part", "/data/part", sep="/", casefold=False) is True


def test_windows_paths_are_case_insensitive():
    assert is_same_or_inside(r"D:\Part\Out", r"d:\part", sep="\\", casefold=True) is True
    assert is_same_or_inside(r"E:\audit", r"D:\old", sep="\\", casefold=True) is False


def test_output_inside_source_is_rejected_and_creates_nothing(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    (source / "umowa.pdf").write_bytes(b"%PDF-1.4\n")
    output = source / "out"

    with pytest.raises(OutputInsideSource):
        assert_output_outside_source(source, output)

    assert list(source.rglob("*")) == [source / "umowa.pdf"]


def test_output_equal_to_source_is_rejected(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    with pytest.raises(OutputInsideSource):
        assert_output_outside_source(source, source)


def test_symlink_output_pointing_into_source_is_rejected(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    (source / "a.txt").write_text("x", encoding="utf-8")
    link = tmp_path / "link-out"
    link.symlink_to(source, target_is_directory=True)

    with pytest.raises(OutputInsideSource):
        assert_output_outside_source(source, link)

    assert sorted(p.name for p in source.iterdir()) == ["a.txt"]


def test_sibling_output_is_accepted(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    output = tmp_path / "audit"
    assert_output_outside_source(source, output)


def test_missing_source_is_rejected(tmp_path: Path):
    with pytest.raises(ScanSourceError):
        assert_output_outside_source(tmp_path / "missing", tmp_path / "audit")
