"""Offline Authenticode check for executables and installer packages (owner decision:
a signed program is obtainable again, an unsigned one stays on REVIEW).

The file is only read by the Windows trust provider — it is never executed. The
call uses cache-only URL retrieval so a scan never waits on the network. When the
API is not available (other platform, broken wintrust) the result is None and the
file keeps its usual REVIEW path.
"""

from __future__ import annotations

import ctypes
import sys

VALID = "valid"
UNSIGNED = "unsigned"
INVALID = "invalid"

# Extension -> the content type it must have. WinVerifyTrust reads PE, MSI (OLE) and
# MSIX/APPX (zip) signatures with the same call.
SIGNABLE = {
    "exe": "pe",
    "dll": "pe",
    "msi": "ole",
    "msix": "zip",
    "msixbundle": "zip",
    "appx": "zip",
    "appxbundle": "zip",
}

# TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_PROVIDER_UNKNOWN:
# the file simply carries no signature.
_UNSIGNED_CODES = frozenset({0x800B0100, 0x800B0003, 0x800B0001})

_WTD_UI_NONE = 2
_WTD_REVOKE_NONE = 0
_WTD_CHOICE_FILE = 1
_WTD_STATE_ACTION_VERIFY = 1
_WTD_STATE_ACTION_CLOSE = 2
_WTD_REVOCATION_CHECK_NONE = 0x10
_WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000


def classify_hresult(code: int) -> str:
    """Map a WinVerifyTrust return code to valid / unsigned / invalid."""
    value = code & 0xFFFFFFFF
    if value == 0:
        return VALID
    if value in _UNSIGNED_CODES:
        return UNSIGNED
    return INVALID


if sys.platform == "win32":
    from ctypes import wintypes

    class _GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class _WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pcwszFilePath", wintypes.LPCWSTR),
            ("hFile", wintypes.HANDLE),
            ("pgKnownSubject", ctypes.POINTER(_GUID)),
        ]

    class _WINTRUST_DATA(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pPolicyCallbackData", ctypes.c_void_p),
            ("pSIPClientData", ctypes.c_void_p),
            ("dwUIChoice", wintypes.DWORD),
            ("fdwRevocationChecks", wintypes.DWORD),
            ("dwUnionChoice", wintypes.DWORD),
            ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
            ("dwStateAction", wintypes.DWORD),
            ("hWVTStateData", wintypes.HANDLE),
            ("pwszURLReference", wintypes.LPWSTR),
            ("dwProvFlags", wintypes.DWORD),
            ("dwUIContext", wintypes.DWORD),
        ]

    _GUID_VERIFY_V2 = _GUID(
        0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE)
    )
    _VERIFY = None
    _LOAD_ERROR = ""


def _verify_function():
    """WinVerifyTrust with fixed argument types, loaded once per process."""
    global _VERIFY, _LOAD_ERROR
    if _VERIFY is not None or _LOAD_ERROR:
        return _VERIFY
    try:
        library = ctypes.WinDLL("wintrust", use_last_error=True)
        function = library.WinVerifyTrust
        function.restype = ctypes.c_long
        function.argtypes = [wintypes.HWND, ctypes.POINTER(_GUID), ctypes.c_void_p]
        _VERIFY = function
    except (OSError, AttributeError) as exc:  # pragma: no cover - depends on the host
        _LOAD_ERROR = f"{type(exc).__name__}: {exc}"
    return _VERIFY


def authenticode_status(path: str) -> dict | None:
    """{'status': 'valid'|'unsigned'|'invalid', 'code': '0x...'} or None when unavailable."""
    if sys.platform != "win32":
        return None
    verify = _verify_function()
    if verify is None:
        return None
    try:
        file_info = _WINTRUST_FILE_INFO(
            cbStruct=ctypes.sizeof(_WINTRUST_FILE_INFO),
            pcwszFilePath=str(path),
            hFile=None,
            pgKnownSubject=None,
        )
        data = _WINTRUST_DATA(
            cbStruct=ctypes.sizeof(_WINTRUST_DATA),
            pPolicyCallbackData=None,
            pSIPClientData=None,
            dwUIChoice=_WTD_UI_NONE,
            fdwRevocationChecks=_WTD_REVOKE_NONE,
            dwUnionChoice=_WTD_CHOICE_FILE,
            pFile=ctypes.pointer(file_info),
            dwStateAction=_WTD_STATE_ACTION_VERIFY,
            hWVTStateData=None,
            pwszURLReference=None,
            dwProvFlags=_WTD_REVOCATION_CHECK_NONE | _WTD_CACHE_ONLY_URL_RETRIEVAL,
            dwUIContext=0,
        )
        code = verify(None, ctypes.byref(_GUID_VERIFY_V2), ctypes.byref(data))
        data.dwStateAction = _WTD_STATE_ACTION_CLOSE
        verify(None, ctypes.byref(_GUID_VERIFY_V2), ctypes.byref(data))
    except (OSError, ctypes.ArgumentError):  # pragma: no cover - depends on the host
        return None
    return {"status": classify_hresult(code), "code": f"0x{code & 0xFFFFFFFF:08X}"}
