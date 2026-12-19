"""Performance-oriented scan options: batch DB writes, --fast, phase timings."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from partition_auditor.cli import main
from partition_auditor.controller import run_scan
from partition_auditor.db import Database
from partition_auditor.models import FileRecord


def _many_files(tmp_path: Path, n: int = 80) -> tuple[Path, Path]:
    source = tmp_path / "part"
    source.mkdir()
    for i in range(n):
        (source / f"f{i:03d}.txt").write_text(f"row-{i}", encoding="utf-8")
    (source / "doc.pdf").write_bytes(b"%PDF-1.4\nhello")
    output = tmp_path / "audit"
    return source, output


def test_upsert_files_stores_a_batch_atomically(tmp_path: Path):
    db_path = tmp_path / "db" / "t.sqlite"
    records = [
        FileRecord(
            path=f"C:/x/f{i}.txt",
            rel_path=f"f{i}.txt",
            name=f"f{i}.txt",
            ext="txt",
            is_dir=False,
            size=1,
        )
        for i in range(25)
    ]
    with Database(db_path) as db:
        db.upsert_files(records)
        assert db.count("is_dir = 0") == 25
        assert {rec.name for rec in db.iter_files()} == {f"f{i}.txt" for i in range(25)}


def test_fast_scan_skips_content_extraction(tmp_path: Path):
    source, output = _many_files(tmp_path, n=5)
    summary = run_scan(source, output, enable_ai=False, mode="fast")
    assert summary.files >= 5
    with Database(summary.database) as db:
        pdf = next(rec for rec in db.iter_files() if rec.name == "doc.pdf")
        # Fast mode never opens extractors — status stays unset.
        assert pdf.extraction_status in (None, "none", "")
        assert db.get_meta("scan_mode") == "fast"
    assert not (output / "extraction.md").exists()
    assert not (output / "thumbnails").exists() or not any((output / "thumbnails").iterdir())


def test_full_scan_still_extracts_pdf(tmp_path: Path):
    source, output = _many_files(tmp_path, n=2)
    run_scan(source, output, enable_ai=False, mode="full")
    with Database(output / "database" / "file_audit.sqlite") as db:
        pdf = next(rec for rec in db.iter_files() if rec.name == "doc.pdf")
        assert pdf.extraction_status in {"full", "partial", "metadata_only", "failed"}


def test_scan_log_records_phase_timings(tmp_path: Path):
    source, output = _many_files(tmp_path, n=3)
    run_scan(source, output, enable_ai=False, mode="fast")
    log = (output / "logs" / "scan.log").read_text(encoding="utf-8")
    assert "phase=walk" in log
    assert "phase=decide" in log
    assert "phase=report" in log
    with Database(output / "database" / "file_audit.sqlite") as db:
        timing = db.get_meta("phase_timings_json")
        assert timing is not None
        assert "walk" in timing
    summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
    assert summary["scan_mode"] == "fast"
    assert "walk" in summary["phase_timings"]


def test_cli_fast_flag(tmp_path: Path):
    source, output = _many_files(tmp_path, n=3)
    assert main(["scan", str(source), "--out", str(output), "--no-ai", "--fast"]) == 0
    with Database(output / "database" / "file_audit.sqlite") as db:
        assert db.get_meta("scan_mode") == "fast"


def test_full_scan_defers_binary_opens(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    (source / "photo.jpg").write_bytes(b"\xff\xd8\xff\xe0rest")
    (source / "lib.dll").write_bytes(b"MZ" + b"\x00" * 64)
    nm = source / "node_modules" / "x"
    nm.mkdir(parents=True)
    (nm / "index.js").write_text("1", encoding="utf-8")
    output = tmp_path / "out"
    run_scan(source, output, enable_ai=False, mode="full")
    with Database(output / "database" / "file_audit.sqlite") as db:
        by = {rec.name: rec for rec in db.iter_files() if not rec.is_dir}
        assert by["lib.dll"].evidence.get("content_deferred") is True
        assert by["lib.dll"].magic_type == "pe"
        assert by["index.js"].evidence.get("content_deferred") is True
        assert by["photo.jpg"].quick_hash is not None
        assert int(db.get_meta("content_deferred_files") or "0") >= 2


def test_full_scan_does_not_extract_deferred_files(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    (source / "photo.jpg").write_bytes(b"\xff\xd8\xff\xe0rest")
    nm = source / "node_modules" / "pkg"
    nm.mkdir(parents=True)
    (nm / "readme.md").write_text("do not extract", encoding="utf-8")
    (nm / "blob").write_text("extensionless", encoding="utf-8")
    output = tmp_path / "out"
    run_scan(source, output, enable_ai=False, mode="full")
    with Database(output / "database" / "file_audit.sqlite") as db:
        by = {rec.name: rec for rec in db.iter_files() if not rec.is_dir}
        assert by["readme.md"].evidence.get("content_deferred") is True
        assert by["readme.md"].extraction_status in (None, "none", "")
        assert by["blob"].extraction_status in (None, "none", "")
        assert by["photo.jpg"].extraction_status not in (None, "none", "")


def test_full_after_fast_rereads_files_and_hashes_deferred(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    (source / "notes.txt").write_text("hello", encoding="utf-8")
    (source / "lib.dll").write_bytes(b"MZ" + b"\x00" * 32)
    output = tmp_path / "out"
    run_scan(source, output, enable_ai=False, mode="fast")
    run_scan(source, output, enable_ai=False, mode="full", sha256_mode="all", resume=True)
    with Database(output / "database" / "file_audit.sqlite") as db:
        by = {rec.name: rec for rec in db.iter_files() if not rec.is_dir}
        assert by["notes.txt"].quick_hash is not None
        assert by["notes.txt"].sha256 is not None
        assert by["lib.dll"].sha256 is not None
        assert by["lib.dll"].magic_type == "pe"
        assert db.get_meta("scan_status") == "complete"


def test_sha256_all_hashes_deferred_files_without_extracting_them(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    nm = source / "node_modules" / "pkg"
    nm.mkdir(parents=True)
    (nm / "readme.md").write_text("do not extract", encoding="utf-8")
    (nm / "blob").write_text("extensionless", encoding="utf-8")
    output = tmp_path / "out"
    run_scan(source, output, enable_ai=False, mode="full", sha256_mode="all")
    with Database(output / "database" / "file_audit.sqlite") as db:
        by = {rec.name: rec for rec in db.iter_files() if not rec.is_dir}
        for name in ("readme.md", "blob"):
            assert by[name].sha256 is not None
            assert by[name].evidence.get("content_deferred") is True
            assert by[name].extraction_status in (None, "none", "")


def test_fast_keep_review_is_compact(tmp_path: Path):
    source, output = _many_files(tmp_path, n=30)
    run_scan(source, output, enable_ai=False, mode="fast")
    text = (output / "keep_review.md").read_text(encoding="utf-8")
    # Compact list: one line per file, not a ## section each.
    assert text.count("## `") == 0
    assert "files." in text or "files" in text.lower()


def test_deferred_msi_keeps_a_type_so_its_signature_is_checked(tmp_path: Path):
    from partition_auditor.content import _should_check_signature

    source = tmp_path / "part"
    source.mkdir()
    (source / "setup.msi").write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64)
    output = tmp_path / "out"
    run_scan(source, output, enable_ai=False, mode="full")
    with Database(output / "database" / "file_audit.sqlite") as db:
        msi = next(rec for rec in db.iter_files() if rec.name == "setup.msi")
    assert msi.evidence.get("content_deferred") is True
    assert msi.magic_type == "ole"
    msi.evidence.pop("authenticode", None)
    assert _should_check_signature(msi)
