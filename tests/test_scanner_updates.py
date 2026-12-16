"""Unit tests for the updated scanner.py improvements."""

from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path

import pytest

from partition_auditor.ntfs import FsMetadata
from partition_auditor.scanner import (
    _QUICK_HASH_FULL_THRESHOLD,
    _read_signals,
    _strip_extended_prefix,
    entry_disposition,
    iter_records,
    open_read_only,
)


class _DummyCollector:
    def enrich(self, path: str, st: os.stat_result | None) -> FsMetadata:
        if st is None:
            return FsMetadata()
        return FsMetadata(
            size=int(st.st_size),
            mtime=float(st.st_mtime),
            ctime=float(st.st_ctime),
            atime=float(st.st_atime),
            is_dir=os.path.isdir(path),
        )


def test_strip_extended_prefix() -> None:
    assert _strip_extended_prefix(r"\\?\C:\Users\Jan\plik.txt") == r"C:\Users\Jan\plik.txt"
    assert _strip_extended_prefix(r"\\?\UNC\server\share\plik.txt") == r"\\server\share\plik.txt"
    assert _strip_extended_prefix(r"C:\Users\Jan\plik.txt") == r"C:\Users\Jan\plik.txt"


def test_quick_hash_sampled_for_large_files_detects_middle_and_tail_changes(tmp_path: Path) -> None:
    size = _QUICK_HASH_FULL_THRESHOLD + 65536
    base = bytearray(b"A" * size)
    p1 = tmp_path / "f1.bin"
    p2 = tmp_path / "f2.bin"
    p3 = tmp_path / "f3.bin"
    p1.write_bytes(base)

    mid_modified = bytearray(base)
    mid_modified[size // 2] = ord("B")
    p2.write_bytes(mid_modified)

    tail_modified = bytearray(base)
    tail_modified[-10] = ord("C")
    p3.write_bytes(tail_modified)

    h1, q1, d1 = _read_signals(str(p1), size=size, sha256=False, opener=open_read_only)
    h2, q2, d2 = _read_signals(str(p2), size=size, sha256=False, opener=open_read_only)
    h3, q3, d3 = _read_signals(str(p3), size=size, sha256=False, opener=open_read_only)

    assert len(h1) == 4096
    assert d1 is None and d2 is None and d3 is None
    assert q1 != q2
    assert q1 != q3
    assert q2 != q3


def test_sha256_mode_reads_entire_large_file(tmp_path: Path) -> None:
    size = _QUICK_HASH_FULL_THRESHOLD + 12345
    payload = os.urandom(size)
    target = tmp_path / "full.bin"
    target.write_bytes(payload)

    _header, quick, digest = _read_signals(str(target), size=size, sha256=True, opener=open_read_only)
    assert quick
    assert digest == hashlib.sha256(payload).hexdigest()


def test_parallel_io_workers_preserves_order_and_clean_paths(tmp_path: Path) -> None:
    docs = tmp_path / "Documents"
    docs.mkdir()
    expected_texts = {}
    for idx in range(15):
        f = docs / f"doc_{idx:02d}.txt"
        content = f"Dokument testowy numer {idx}\n".encode("utf-8")
        f.write_bytes(content)
        expected_texts[str(f)] = content

    seq_records = list(
        iter_records(tmp_path, collector=_DummyCollector(), sha256=False, io_workers=1)
    )
    par_records = list(
        iter_records(tmp_path, collector=_DummyCollector(), sha256=False, io_workers=4)
    )

    assert [r.path for r in seq_records] == [r.path for r in par_records]
    assert [r.quick_hash for r in seq_records] == [r.quick_hash for r in par_records]
    for rec in par_records:
        assert not rec.path.startswith("\\\\?\\")
        assert "_pending_signal_read" not in rec.evidence


def test_entry_disposition_handles_volume_of_oserror(tmp_path: Path) -> None:
    f = tmp_path / "sample.txt"
    f.write_text("hello", encoding="utf-8")
    entry = next(os.scandir(tmp_path))

    def broken_volume(_path: str) -> int:
        raise OSError("device query failed")

    assert entry_disposition(entry, root_dev=1, volume_of=broken_volume) == "error"
