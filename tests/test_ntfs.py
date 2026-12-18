"""NTFS signals. Parsing is pure; the Win32 calls sit behind an API object."""

import os
import sys
from pathlib import Path

import pytest

from partition_auditor.ntfs import (
    FILE_ATTRIBUTE_HIDDEN,
    FILE_ATTRIBUTE_OFFLINE,
    FILE_ATTRIBUTE_REPARSE_POINT,
    NtfsUnavailable,
    PosixMetadataCollector,
    PyWin32Api,
    RawNtfs,
    WindowsMetadataCollector,
    extended_path,
    format_file_id,
    normalize_stream_name,
    parse_zone_identifier,
)


def test_zone_identifier_parser_reads_id_host_and_referrer():
    text = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://ref.example/a\r\nHostUrl=https://example.pl/b\r\n"
    zone = parse_zone_identifier(text)
    assert zone.zone_id == 3
    assert zone.host == "https://example.pl/b"
    assert zone.referrer == "https://ref.example/a"


def test_zone_identifier_ignores_a_non_numeric_id():
    zone = parse_zone_identifier("ZoneId=abc\nHostUrl=https://example.pl\n")
    assert zone.zone_id is None
    assert zone.host == "https://example.pl"


def test_empty_zone_identifier_has_no_fields():
    zone = parse_zone_identifier("")
    assert zone.zone_id is None
    assert zone.host is None
    assert zone.referrer is None


def test_default_data_stream_is_not_an_alternate_stream():
    assert normalize_stream_name("::$DATA") is None
    assert normalize_stream_name(":Zone.Identifier:$DATA") == "Zone.Identifier"
    assert normalize_stream_name(":favicon:$DATA") == "favicon"


def test_extended_path_prefix_is_applied_only_for_windows_opens():
    assert extended_path(r"D:\Users\Jan\Zdjęcia\a.txt", platform="nt") == r"\\?\D:\Users\Jan\Zdjęcia\a.txt"
    assert extended_path(r"\\server\share\a.txt", platform="nt") == r"\\?\UNC\server\share\a.txt"
    assert extended_path(r"\\?\D:\already", platform="nt") == r"\\?\D:\already"
    assert extended_path("/tmp/part/a.txt", platform="posix") == "/tmp/part/a.txt"


def test_file_id_is_a_stable_64_bit_hex():
    assert format_file_id(0, 42) == "000000000000002a"
    assert format_file_id(1, 0) == "0000000100000000"


class _Api:
    """Stand-in for the Win32 calls. The collector's translation is what is asserted.

    On Windows pywin32 is real and applies NTFS signals: NtfsUnavailable is only
    raised where the calls cannot run. Skip the adapter checks on Windows.
    """

    def __init__(self, raw: RawNtfs) -> None:
        self._raw = raw

    def read(self, path: str) -> RawNtfs:
        return self._raw


def test_windows_collector_translates_sid_zone_ads_and_file_id():
    raw = RawNtfs(
        attributes=FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_REPARSE_POINT,
        owner_sid="S-1-5-18",
        n_links=2,
        index_high=0,
        index_low=42,
        allocated_size=4096,
        stream_names=["::$DATA", ":Zone.Identifier:$DATA", ":favicon:$DATA"],
        streams={
            "Zone.Identifier": b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.pl/file\r\n",
        },
        link_target=r"D:\Users\Jan\Real",
    )
    meta = WindowsMetadataCollector(_Api(raw)).enrich(r"D:\Users\Jan\link.txt", st=None)
    assert meta.owner_sid == "S-1-5-18"
    assert meta.zone_id == 3
    assert meta.zone_host == "https://example.pl/file"
    assert meta.ads_names == ["Zone.Identifier", "favicon"]
    assert meta.file_id == "000000000000002a"
    assert meta.hard_links == 2
    assert meta.is_reparse_point is True
    assert meta.is_offline is False
    assert meta.link_target == r"D:\Users\Jan\Real"
    assert meta.allocated_size == 4096
    assert meta.attributes == FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_REPARSE_POINT


def test_offline_attribute_is_recorded():
    raw = RawNtfs(attributes=FILE_ATTRIBUTE_OFFLINE, n_links=1, index_low=7)
    meta = WindowsMetadataCollector(_Api(raw)).enrich(r"D:\cloud\placeholder.docx", st=None)
    assert meta.is_offline is True
    assert meta.is_reparse_point is False
    assert meta.file_id == format_file_id(0, 7)


def test_posix_collector_uses_inode_and_does_not_invent_a_sid(tmp_path: Path):
    path = tmp_path / "umowa.pdf"
    path.write_bytes(b"%PDF-1.4\n")
    st = path.lstat()
    meta = PosixMetadataCollector().enrich(str(path), st)
    assert meta.file_id == str(st.st_ino)
    assert meta.hard_links == st.st_nlink
    assert meta.size == st.st_size
    assert meta.owner_sid is None
    assert meta.ads_names == []
    assert meta.zone_id is None
    assert meta.is_reparse_point is False
    assert meta.is_dir is False


def test_posix_collector_records_a_symlink_target_without_following_it(tmp_path: Path):
    target = tmp_path / "real.txt"
    target.write_text("secret", encoding="utf-8")
    link = tmp_path / "alias.txt"
    link.symlink_to("real.txt")
    meta = PosixMetadataCollector().enrich(str(link), link.lstat())
    assert meta.is_reparse_point is True
    assert meta.is_dir is False
    assert meta.link_target == "real.txt"
    assert meta.size == link.lstat().st_size


def test_safe_readlink_returns_none_for_a_regular_file_and_for_value_error(tmp_path: Path, monkeypatch):
    from partition_auditor.ntfs import _safe_readlink

    regular = tmp_path / "a.txt"
    regular.write_text("x", encoding="utf-8")
    assert _safe_readlink(str(regular)) is None

    def boom(_path):
        raise ValueError("not a symbolic link")

    monkeypatch.setattr(os, "readlink", boom)
    assert _safe_readlink(str(regular)) is None


def test_importing_ntfs_does_not_load_win32_and_the_adapter_refuses_to_start():
    # On Windows pywin32 is real: the adapter applies NTFS signals. NtfsUnavailable
    # applies only where the Win32 calls cannot run. Apply on POSIX only.
    if os.name == 'nt':
        pytest.skip('NTFS calls apply real metadata on Windows: run on POSIX only')
    assert "win32file" not in sys.modules
    assert "win32security" not in sys.modules
    with pytest.raises(NtfsUnavailable):
        PyWin32Api()


def test_module_import_still_has_not_loaded_win32():
    # On Windows pywin32 is real: the adapter applies NTFS signals. Apply on POSIX only.
    if os.name == 'nt':
        pytest.skip('NTFS calls apply real metadata on Windows: run on POSIX only')
    # Constructing the adapter must not leave a half-imported win32 behind on Linux.
    assert "win32file" not in sys.modules
