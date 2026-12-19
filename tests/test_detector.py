"""Magic-byte type detection (FINAL_PLAN.md §2 rule 8, §5.1)."""

from pathlib import Path

import pytest

from partition_auditor.detector import detect_type, shannon_entropy

RULES = Path(__file__).resolve().parents[1] / "rules" / "file_types.yaml"


def test_pdf_signature_matches_and_agrees_with_extension():
    magic, mismatch = detect_type(b"%PDF-1.7\n", "pdf", rules_path=RULES)
    assert magic == "pdf"
    assert mismatch is False


def test_extension_that_lies_is_a_mismatch():
    magic, mismatch = detect_type(b"\xff\xd8\xff\xe0" + b"\x00" * 8, "png", rules_path=RULES)
    assert magic == "jpeg"
    assert mismatch is True


def test_missing_extension_is_not_a_mismatch():
    magic, mismatch = detect_type(b"%PDF-1.4", "", rules_path=RULES)
    assert magic == "pdf"
    assert mismatch is False


def test_both_gif_versions_match():
    magic87, mismatch87 = detect_type(b"GIF87a" + b"\x00" * 8, "gif", rules_path=RULES)
    magic89, _ = detect_type(b"GIF89a" + b"\x00" * 8, "gif", rules_path=RULES)
    assert magic87 == magic89 == "gif"
    assert mismatch87 is False


def test_heic_is_preferred_over_generic_mp4():
    # 4 byte size prefix, then 'ftyp' + 'hei' brand.
    header = b"\x00\x00\x00\x18" + b"ftyphei" + b"\x00" * 8
    magic, mismatch = detect_type(header, "mp4", rules_path=RULES)
    assert magic == "heic_brand"
    assert mismatch is True


def test_office_open_xml_is_a_zip_and_not_a_mismatch():
    magic, mismatch = detect_type(b"PK\x03\x04" + b"\x00" * 16, "docx", rules_path=RULES)
    assert magic == "zip"
    assert mismatch is False


def test_wave_is_preferred_over_generic_riff():
    header = b"RIFF" + b"\x00\x00\x00\x00" + b"WAVE" + b"\x00" * 8
    magic, mismatch = detect_type(header, "wav", rules_path=RULES)
    assert magic == "riff_wave"
    assert mismatch is False


def test_msi_transform_and_patch_are_ole_not_a_mismatch():
    header = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 8
    for ext in ("mst", "msp", "msi"):
        magic, mismatch = detect_type(header, ext, rules_path=RULES)
        assert magic == "ole", ext
        assert mismatch is False, ext


def test_jfif_and_avif_photos_are_not_a_mismatch():
    assert detect_type(b"\xff\xd8\xff\xe0\x00\x10JFIF\x00", "jfif", rules_path=RULES) == ("jpeg", False)
    assert detect_type(b"\x00\x00\x00\x1cftypavif\x00\x00", "avif", rules_path=RULES) == ("mp4", False)


def test_unknown_bytes_have_no_type():
    magic, mismatch = detect_type(b"hello world", "txt", rules_path=RULES)
    assert magic is None
    assert mismatch is False


def test_truncated_header_does_not_match():
    magic, _ = detect_type(b"%PD", "pdf", rules_path=RULES)
    assert magic is None


def test_uniform_bytes_have_zero_entropy():
    assert shannon_entropy(b"A" * 1024) == 0.0


def test_two_equally_likely_bytes_have_entropy_one():
    assert shannon_entropy(b"\x00\xff" * 512) == pytest.approx(1.0)


def test_entropy_uses_only_the_first_kilobyte():
    # First KB is constant; the rest would raise entropy if it were included.
    data = b"A" * 1024 + bytes(range(256)) * 4
    assert shannon_entropy(data) == 0.0


def test_empty_buffer_has_zero_entropy():
    assert shannon_entropy(b"") == 0.0


def test_zip_based_packages_are_not_a_mismatch():
    for ext in ("hpi", "nupkg", "vsix", "whl", "war"):
        magic, mismatch = detect_type(b"PK\x03\x04" + b"\x00" * 16, ext, rules_path=RULES)
        assert (magic, mismatch) == ("zip", False), ext


def test_pe_family_extensions_are_not_a_mismatch():
    for ext in ("acm", "ds", "ax", "mui", "pyd"):
        magic, mismatch = detect_type(b"MZ" + b"\x00" * 62, ext, rules_path=RULES)
        assert (magic, mismatch) == ("pe", False), ext
