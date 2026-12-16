"""Copy KEEP files without modifying the source. No network."""

from pathlib import Path

import pytest

from partition_auditor.controller import run_scan
from partition_auditor.copy_keep import LOG_NAME, MANIFEST_NAME, copy_selected, destination_path
from partition_auditor.safety import OutputInsideSource
from partition_auditor.ui import BIND_HOST, make_server
from tests.fs_snapshot import content_snapshot, metadata_snapshot


def _audit(tmp_path: Path) -> tuple[Path, Path, str]:
    source = tmp_path / "part"
    folder = source / "Users" / "Jan" / "Zdjęcia"
    folder.mkdir(parents=True)
    payload = "Umowa o świadczenie — ąęłść".encode()
    target = folder / "umowa.txt"
    target.write_bytes(payload)
    long_name = "ł" * 40 + ".txt"
    (folder / long_name).write_text("long", encoding="utf-8")
    output = tmp_path / "audit"
    run_scan(source, output, enable_ai=False)
    return source, output, str(target.resolve())


def test_refuses_a_destination_inside_the_source_and_leaves_it_unchanged(tmp_path: Path):
    source, output, path = _audit(tmp_path)
    before_meta = metadata_snapshot(source)
    before_content = content_snapshot(source)
    with pytest.raises(OutputInsideSource):
        copy_selected(output, source / "rescue", [path])
    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content
    assert not (source / "rescue").exists()


def test_copy_verifies_hash_preserves_time_and_resumes(tmp_path: Path):
    source, output, path = _audit(tmp_path)
    before_meta = metadata_snapshot(source)
    before_content = content_snapshot(source)
    destination = tmp_path / "rescue"
    first = copy_selected(output, destination, [path])
    assert first[0]["status"] == "copied"
    copied = destination / "Users" / "Jan" / "Zdjęcia" / "umowa.txt"
    assert copied.read_bytes() == (source / "Users" / "Jan" / "Zdjęcia" / "umowa.txt").read_bytes()
    assert copied.stat().st_mtime_ns == (source / "Users" / "Jan" / "Zdjęcia" / "umowa.txt").stat().st_mtime_ns
    second = copy_selected(output, destination, [path])
    assert second[0]["status"] == "skipped"
    copied.write_bytes(b"tampered")
    third = copy_selected(output, destination, [path])
    assert third[0]["status"] == "copied"
    assert third[0]["sha256"] == first[0]["sha256"]
    assert copied.read_bytes().startswith(b"Umowa")
    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content
    manifest = (output / MANIFEST_NAME).read_text(encoding="utf-8")
    assert "copied" in manifest
    log = (output / LOG_NAME).read_text(encoding="utf-8")
    assert "skipped" in log
    missing = copy_selected(output, destination, [str(source / "missing.txt")])
    assert missing[0]["status"] == "failed"


def test_unicode_and_long_windows_paths():
    rel = "Zdjęcia/" + ("ąęłść/" * 40) + ("ł" * 40) + ".pdf"
    built = destination_path(Path("D:/rescue"), rel, platform="nt")
    text = str(built)
    assert text.startswith("\\\\?\\")
    assert "ąęłść" in text
    assert "ł" * 40 in text
    with pytest.raises(ValueError):
        destination_path(Path("/rescue"), "Users/../Windows/notepad.exe")


def test_ui_binds_only_to_localhost(tmp_path: Path):
    server = make_server(tmp_path, 0)
    try:
        host, _port = server.server_address
        assert host == BIND_HOST == "127.0.0.1"
    finally:
        server.server_close()
