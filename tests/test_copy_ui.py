"""Copy kept files without modifying the source. No network."""

import csv
import hashlib
from pathlib import Path

import pytest

from partition_auditor.controller import run_scan
from partition_auditor.copy_keep import LOG_NAME, destination_path
from partition_auditor.export import ExportJob, ExportSettings
from partition_auditor.export_7z import MANIFEST_NAME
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


def _export(output: Path, destination: Path, path: str) -> dict:
    job = ExportJob()
    job.start(output, ExportSettings(select="paths", paths=[path], destination=str(destination)))
    return job.wait(timeout=30)


def test_copy_verifies_hash_preserves_time_and_resumes(tmp_path: Path):
    source, output, path = _audit(tmp_path)
    before = (metadata_snapshot(source), content_snapshot(source))
    destination = tmp_path / "rescue"
    original = source / "Users" / "Jan" / "Zdjęcia" / "umowa.txt"
    copied = destination / "Users" / "Jan" / "Zdjęcia" / "umowa.txt"
    assert _export(output, destination, path)["copied"] == 1
    assert copied.read_bytes() == original.read_bytes()
    assert copied.stat().st_mtime_ns == original.stat().st_mtime_ns
    assert _export(output, destination, path)["skipped"] == 1
    copied.write_bytes(b"x" * original.stat().st_size)  # same size, other bytes: only the hash can tell
    assert _export(output, destination, path)["copied"] == 1
    assert copied.read_bytes() == original.read_bytes()
    with (destination / MANIFEST_NAME).open(encoding="utf-8") as handle:
        assert [row["sha256"] for row in csv.DictReader(handle)] == [hashlib.sha256(original.read_bytes()).hexdigest()]
    assert "skipped" in (output / LOG_NAME).read_text(encoding="utf-8")
    assert (metadata_snapshot(source), content_snapshot(source)) == before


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
