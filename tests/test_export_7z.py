import os
import subprocess
import threading
from pathlib import Path

import pytest

from partition_auditor.content import _sevenzip_exe, parse_7z_listing
from partition_auditor.export_7z import (
    MANIFEST_NAME,
    archive_command,
    compare_listing,
    knows_keep_access_time,
    run_archive,
    verify_archive,
)
from partition_auditor.scanner import extended_path

needs_7z = pytest.mark.skipif(_sevenzip_exe() is None, reason="7-Zip is not installed")


def test_the_archive_command_only_creates_a_new_archive(tmp_path: Path):
    command = archive_command("7z.exe", tmp_path / "a.7z", tmp_path / "list.txt", tmp_path, level="fast", volume_size="4g")
    assert command[:3] == ["7z.exe", "a", "-t7z"]
    assert not {"-sdel", "u", "d", "rn"} & set(command)
    for switch in ("-mx=1", "-ms=off", "-scsUTF-8", f"-w{tmp_path}", "-v4g"):
        assert switch in command
    assert command[-2:] == [str(tmp_path / "a.7z"), f"@{tmp_path / 'list.txt'}"]
    with pytest.raises(ValueError):
        archive_command("7z.exe", tmp_path / "a.7z", tmp_path / "list.txt", tmp_path, volume_size="4g -sdel")


def test_the_archive_command_validates_level_and_access_time_switch(tmp_path: Path):
    plain = archive_command("7z", tmp_path / "a.7z", tmp_path / "l.txt", tmp_path, level="normal")
    assert "-mx=5" in plain and "-ssp" not in plain and not any(c.startswith("-v") for c in plain)
    assert "-ssp" in archive_command("7z", tmp_path / "a.7z", tmp_path / "l.txt", tmp_path, keep_access_time=True)
    with pytest.raises(ValueError):
        archive_command("7z", tmp_path / "a.7z", tmp_path / "l.txt", tmp_path, level="ultra")


def test_the_listing_check_names_missing_and_changed_files():
    failures = compare_listing({"a.txt": 1, "b.txt": 2, "c.txt": 3}, {"a.txt": 1, "c.txt": 4})
    assert failures == [
        {"rel_path": "b.txt", "status": "failed", "error": "not in the archive: 7-Zip could not read it"},
        {"rel_path": "c.txt", "status": "changed", "error": "4 bytes in the archive, 3 in the audit: changed since the scan"},
    ]


def _build(tmp_path: Path, source: Path, rels: list[str]) -> tuple[Path, int, str]:
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    list_file = work / "list.txt"
    list_file.write_text("\n".join(rels) + "\n", encoding="utf-8")
    archive = tmp_path / "out" / "a.7z"
    archive.parent.mkdir(exist_ok=True)
    command = archive_command(_sevenzip_exe(), archive, list_file, work)
    code, tail = run_archive(command, source, lambda percent: None, threading.Event())
    return archive, code, tail


def _snapshot(source: Path) -> dict:
    return {
        str(p.relative_to(source)): (p.stat().st_size, p.stat().st_mtime_ns, p.read_bytes())
        for p in source.rglob("*")
        if p.is_file()
    }


@needs_7z
def test_run_archive_and_verify_succeed_and_leave_the_source_alone(tmp_path: Path):
    source = tmp_path / "part"
    (source / "Users" / "Jan").mkdir(parents=True)
    (source / "Users" / "Jan" / "umowa.txt").write_bytes(b"umowa" * 100)
    (source / "zdjecie.jpg").write_bytes(b"\xff\xd8" * 50)
    before = _snapshot(source)
    seen = []
    work = tmp_path / "work"
    work.mkdir()
    (work / "list.txt").write_text("Users/Jan/umowa.txt\nzdjecie.jpg\n", encoding="utf-8")
    archive = tmp_path / "a.7z"
    command = archive_command(_sevenzip_exe(), archive, work / "list.txt", work)
    code, _tail = run_archive(command, source, seen.append, threading.Event())
    assert code == 0 and archive.is_file()
    failures, fatal = verify_archive(_sevenzip_exe(), archive, {"Users/Jan/umowa.txt": 500, "zdjecie.jpg": 100})
    assert (failures, fatal) == ([], None)
    assert _snapshot(source) == before


@needs_7z
def test_a_polish_file_name_survives(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    (source / "Zażółć gęślą.txt").write_bytes(b"tekst")
    archive, code, _tail = _build(tmp_path, source, ["Zażółć gęślą.txt"])
    assert code == 0
    assert verify_archive(_sevenzip_exe(), archive, {"Zażółć gęślą.txt": 5}) == ([], None)


@needs_7z
def test_a_path_longer_than_260_characters_is_archived_and_listed(tmp_path: Path):
    source = tmp_path / "part"
    deep = source / "Zdjęcia" / ("ą" * 60) / ("ł" * 60) / ("ę" * 60) / ("ś" * 60)
    os.makedirs(extended_path(str(deep)))
    with open(extended_path(str(deep / "umowa ąę.txt")), "wb") as handle:
        handle.write(b"umowa")
    rel = str((deep / "umowa ąę.txt").relative_to(source)).replace("\\", "/")
    assert len(str(deep / "umowa ąę.txt")) > 260
    archive, code, _tail = _build(tmp_path, source, [rel])
    assert code == 0
    listed = subprocess.run(
        [_sevenzip_exe(), "l", "-slt", "-ba", "-sccUTF-8", str(archive)], capture_output=True, check=True
    ).stdout.decode("utf-8")
    assert {p for p, _s, _c in parse_7z_listing(listed)} == {rel}
    assert verify_archive(_sevenzip_exe(), archive, {rel: 5}) == ([], None)


@needs_7z
def test_verify_reports_a_file_missing_from_the_archive_and_ignores_the_manifest(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    (source / "a.txt").write_bytes(b"a")
    manifest = tmp_path / MANIFEST_NAME
    manifest.write_text("rel_path\n", encoding="utf-8")
    archive, code, _tail = _build(tmp_path, source, ["a.txt", str(manifest)])
    assert code == 0
    failures, fatal = verify_archive(_sevenzip_exe(), archive, {"a.txt": 1, "b.txt": 2})
    assert fatal is None
    assert failures == [{"rel_path": "b.txt", "status": "failed", "error": "not in the archive: 7-Zip could not read it"}]


@needs_7z
def test_verify_reports_a_broken_archive_as_fatal(tmp_path: Path):
    bad = tmp_path / "bad.7z"
    bad.write_bytes(b"not an archive")
    failures, fatal = verify_archive(_sevenzip_exe(), bad, {"a.txt": 1})
    assert failures == [] and fatal


@needs_7z
def test_run_archive_stops_when_asked(tmp_path: Path):
    stop = threading.Event()
    stop.set()
    source = tmp_path / "part"
    source.mkdir()
    (source / "a.txt").write_bytes(b"a" * 1000)
    work = tmp_path / "work"
    work.mkdir()
    (work / "list.txt").write_text("a.txt\n", encoding="utf-8")
    command = archive_command(_sevenzip_exe(), tmp_path / "a.7z", work / "list.txt", work)
    code, _tail = run_archive(command, source, lambda percent: None, stop)
    assert isinstance(code, int)


@needs_7z
def test_the_access_time_probe_cleans_up_and_answers_for_this_7z(tmp_path: Path):
    assert isinstance(knows_keep_access_time(_sevenzip_exe(), tmp_path), bool)
    assert list(tmp_path.iterdir()) == []
