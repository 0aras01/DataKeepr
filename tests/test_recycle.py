"""$Recycle.Bin $I records (FINAL_PLAN.md §12)."""

import struct

from partition_auditor.recycle import parse_recycle_i


def _utf16z(text: str) -> bytes:
    return (text + "\x00").encode("utf-16le")


def test_version1_original_path_is_the_null_terminated_utf16_string():
    path = r"D:\Users\Jan\Dokumenty\Umowa.pdf"
    blob = struct.pack("<QQQ", 1, 4096, 0) + _utf16z(path)
    info = parse_recycle_i(blob)
    assert info is not None
    assert info.original_path == path
    assert info.original_size == 4096


def test_version2_original_path_uses_the_character_count():
    path = r"C:\Users\Jan\Desktop\notatka.txt"
    encoded = path.encode("utf-16le")
    blob = struct.pack("<QQQI", 2, 12, 0, len(path)) + encoded
    info = parse_recycle_i(blob)
    assert info is not None
    assert info.original_path == path
    assert info.original_size == 12


def test_unknown_version_is_not_a_recycle_record():
    assert parse_recycle_i(b"\x00" * 32) is None
    assert parse_recycle_i(b"short") is None
