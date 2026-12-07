"""Original paths stored in Windows $Recycle.Bin `$I` files (FINAL_PLAN.md §12)."""

from __future__ import annotations

import struct
from dataclasses import dataclass


@dataclass(frozen=True)
class RecycleEntry:
    original_path: str
    original_size: int


def parse_recycle_i(data: bytes) -> RecycleEntry | None:
    """Parse a `$I` record. Version 1 (Vista–8) and version 2 (Windows 10) are accepted.

    Returns None when the buffer is too short or the version is not 1 or 2.
    """
    if len(data) < 24:
        return None
    version, size, _deleted = struct.unpack_from("<QQQ", data, 0)
    if version == 1:
        path = _utf16_z(data[24:])
    elif version == 2:
        if len(data) < 28:
            return None
        nchars = struct.unpack_from("<I", data, 24)[0]
        path = data[28 : 28 + nchars * 2].decode("utf-16le", "replace").rstrip("\x00")
    else:
        return None
    if not path:
        return None
    return RecycleEntry(original_path=path, original_size=size)


def _utf16_z(data: bytes) -> str:
    if len(data) % 2:
        data = data[:-1]
    text = data.decode("utf-16le", "replace")
    return text.split("\x00", 1)[0]
