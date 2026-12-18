"""Authenticode status mapping. The WinVerifyTrust call itself is host-dependent."""

import sys
from pathlib import Path

from partition_auditor.authenticode import INVALID, UNSIGNED, VALID, authenticode_status, classify_hresult


def test_hresult_mapping():
    assert classify_hresult(0) == VALID
    assert classify_hresult(0x800B0100) == UNSIGNED  # TRUST_E_NOSIGNATURE
    assert classify_hresult(0x800B0003) == UNSIGNED  # TRUST_E_SUBJECT_FORM_UNKNOWN
    assert classify_hresult(0x800B0109) == INVALID  # CERT_E_UNTRUSTEDROOT
    assert classify_hresult(0x80096010) == INVALID  # TRUST_E_BAD_DIGEST


def test_missing_file_never_reports_a_valid_signature(tmp_path: Path):
    target = str(tmp_path / "missing.exe")
    info = authenticode_status(target)
    if sys.platform != "win32":
        assert info is None
        return
    assert info is not None
    assert info["status"] != VALID
