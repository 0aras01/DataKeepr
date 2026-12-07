"""Build a tiny primary registry hive that python-registry can read.

Used only by tests. The cells are the documented REGF/HBIN/NK/VK/LI layout.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field


@dataclass
class _Value:
    name: str
    kind: str  # "sz" or "dword"
    data: str | int


@dataclass
class _Key:
    name: str
    values: list[_Value] = field(default_factory=list)
    children: list[_Key] = field(default_factory=list)


class _Bin:
    def __init__(self) -> None:
        self.buf = bytearray(0x1000)
        self.buf[0:4] = b"hbin"
        struct.pack_into("<I", self.buf, 4, 0)
        struct.pack_into("<I", self.buf, 8, 0x1000)
        self.cursor = 0x20

    def add(self, payload: bytes) -> int:
        total = 4 + len(payload)
        pad = (8 - (total % 8)) % 8
        payload = payload + (b"\x00" * pad)
        total = 4 + len(payload)
        if self.cursor + total > len(self.buf):
            raise RuntimeError("test hive exceeds one hbin")
        rel = self.cursor
        struct.pack_into("<i", self.buf, self.cursor, -total)
        self.buf[self.cursor + 4 : self.cursor + 4 + len(payload)] = payload
        self.cursor += total
        return rel


def _sz(text: str) -> bytes:
    return (text + "\x00").encode("utf-16le")


def _vk_sz(name: str, data_len: int, data_cell: int) -> bytes:
    raw_name = name.encode("ascii")
    rec = bytearray(0x14 + len(raw_name))
    rec[0:2] = b"vk"
    struct.pack_into("<H", rec, 2, len(raw_name))
    struct.pack_into("<I", rec, 4, data_len)
    struct.pack_into("<I", rec, 8, data_cell)
    struct.pack_into("<I", rec, 0xC, 1)  # REG_SZ
    struct.pack_into("<H", rec, 0x10, 1)  # ASCII name
    rec[0x14:] = raw_name
    return bytes(rec)


def _vk_dword(name: str, value: int) -> bytes:
    raw_name = name.encode("ascii")
    rec = bytearray(0x14 + len(raw_name))
    rec[0:2] = b"vk"
    struct.pack_into("<H", rec, 2, len(raw_name))
    struct.pack_into("<I", rec, 4, 4)
    struct.pack_into("<I", rec, 8, value & 0xFFFFFFFF)
    struct.pack_into("<I", rec, 0xC, 4)  # REG_DWORD
    struct.pack_into("<H", rec, 0x10, 1)
    rec[0x14:] = raw_name
    return bytes(rec)


def _nk(name: str, *, root: bool, subkeys: int, subkey_list: int, values: int, value_list: int) -> bytes:
    raw_name = name.encode("ascii")
    rec = bytearray(0x4C + len(raw_name))
    rec[0:2] = b"nk"
    flags = 0x0020 | (0x0004 if root else 0)
    struct.pack_into("<H", rec, 0x02, flags)
    struct.pack_into("<I", rec, 0x14, subkeys)
    struct.pack_into("<I", rec, 0x1C, subkey_list)
    struct.pack_into("<I", rec, 0x24, values if values else 0xFFFFFFFF)
    struct.pack_into("<I", rec, 0x28, value_list)
    struct.pack_into("<H", rec, 0x48, len(raw_name))
    rec[0x4C:] = raw_name
    return bytes(rec)


def _li(offsets: list[int]) -> bytes:
    rec = bytearray(4 + 4 * len(offsets))
    rec[0:2] = b"li"
    struct.pack_into("<H", rec, 2, len(offsets))
    for index, offset in enumerate(offsets):
        struct.pack_into("<I", rec, 4 + 4 * index, offset)
    return bytes(rec)


def _add_key(bin: _Bin, key: _Key, *, root: bool) -> int:
    child_cells = [_add_key(bin, child, root=False) for child in key.children]
    value_cells: list[int] = []
    for item in key.values:
        if item.kind == "sz":
            raw = _sz(str(item.data))
            data_cell = bin.add(raw)
            value_cells.append(bin.add(_vk_sz(item.name, len(raw), data_cell)))
        elif item.kind == "dword":
            value_cells.append(bin.add(_vk_dword(item.name, int(item.data))))
        else:
            raise ValueError(item.kind)
    value_list = bin.add(b"".join(struct.pack("<I", cell) for cell in value_cells)) if value_cells else 0
    subkey_list = bin.add(_li(child_cells)) if child_cells else 0
    cell = bin.add(
        _nk(
            key.name,
            root=root,
            subkeys=len(child_cells),
            subkey_list=subkey_list,
            values=len(value_cells),
            value_list=value_list,
        )
    )
    for child in child_cells:
        struct.pack_into("<I", bin.buf, child + 4 + 0x10, cell)
    return cell


def hive_bytes(root_name: str, children: list[_Key], *, hive_name: str) -> bytes:
    """Serialize a primary hive. `children` hang off the root key."""
    bin = _Bin()
    root_cell = _add_key(bin, _Key(root_name, children=children), root=True)
    header = bytearray(0x1000)
    header[0:4] = b"regf"
    struct.pack_into("<II", header, 4, 1, 1)
    struct.pack_into("<III", header, 0x14, 1, 3, 0)
    struct.pack_into("<I", header, 0x20, 1)
    struct.pack_into("<I", header, 0x24, root_cell)
    struct.pack_into("<I", header, 0x28, 0x1000)
    struct.pack_into("<I", header, 0x2C, 1)
    encoded = hive_name.encode("utf-16le")
    header[0x30 : 0x30 + len(encoded)] = encoded
    checksum = 0
    for offset in range(0, 0x1FC, 4):
        checksum ^= struct.unpack_from("<I", header, offset)[0]
    if checksum == 0:
        checksum = 1
    elif checksum == 0xFFFFFFFF:
        checksum = 0xFFFFFFFE
    struct.pack_into("<I", header, 0x1FC, checksum)
    return bytes(header) + bytes(bin.buf)


def key(
    name: str,
    *children: _Key,
    default: str | None = None,
    dwords: dict[str, int] | None = None,
    **strings: str,
) -> _Key:
    """A key. Keyword arguments are REG_SZ values. `default` is the default value."""
    items: list[_Value] = []
    if default is not None:
        items.append(_Value("", "sz", default))
    items.extend(_Value(item_name, "sz", item_value) for item_name, item_value in strings.items())
    items.extend(_Value(item_name, "dword", item_value) for item_name, item_value in (dwords or {}).items())
    return _Key(name, values=items, children=list(children))
