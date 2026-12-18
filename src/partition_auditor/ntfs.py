"""NTFS metadata (FINAL_PLAN.md §4.1 module 3).

Zone.Identifier text, stream names and file-index formatting are pure and run
anywhere. Reading them off a real volume needs pywin32, which is not installed
on Linux. `PyWin32Api` is the only place those calls live. It opens files with
`GENERIC_READ` and `OPEN_EXISTING` and never requests write access.

On this VM that adapter has not been executed. `WindowsMetadataCollector` is
tested with a stand-in that returns the same raw fields the adapter would.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from typing import Protocol

FILE_ATTRIBUTE_READONLY = 0x00000001
FILE_ATTRIBUTE_HIDDEN = 0x00000002
FILE_ATTRIBUTE_SYSTEM = 0x00000004
FILE_ATTRIBUTE_OFFLINE = 0x00001000
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400

_ERROR_FILE_NOT_FOUND = 2
_ERROR_PATH_NOT_FOUND = 3
_ERROR_ACCESS_DENIED = 5


class NtfsUnavailable(RuntimeError):
    """NTFS metadata was requested where pywin32 is not available."""


@dataclass
class ZoneInfo:
    zone_id: int | None = None
    host: str | None = None
    referrer: str | None = None


@dataclass
class FsMetadata:
    """Stat plus the NTFS signals the scanner stores on a FileRecord."""

    size: int = 0
    allocated_size: int | None = None
    mtime: float | None = None
    ctime: float | None = None
    atime: float | None = None
    attributes: int = 0
    is_reparse_point: bool = False
    is_offline: bool = False
    is_dir: bool = False
    file_id: str | None = None
    hard_links: int | None = None
    owner_sid: str | None = None
    owner_name: str | None = None
    zone_id: int | None = None
    zone_host: str | None = None
    zone_referrer: str | None = None
    ads_names: list[str] = field(default_factory=list)
    link_target: str | None = None


@dataclass
class RawNtfs:
    """What a read-only Win32 query returns, before it is interpreted."""

    attributes: int = 0
    owner_sid: str | None = None
    n_links: int | None = None
    index_high: int = 0
    index_low: int = 0
    allocated_size: int | None = None
    stream_names: list[str] = field(default_factory=list)
    streams: dict[str, bytes] = field(default_factory=dict)
    link_target: str | None = None


class NtfsApi(Protocol):
    def read(self, path: str) -> RawNtfs: ...


def parse_zone_identifier(text: str) -> ZoneInfo:
    """Parse a Zone.Identifier stream. Missing or non-numeric ZoneId stays unset."""
    info = ZoneInfo()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("[") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().casefold()
        value = value.strip()
        if key == "zoneid":
            try:
                info.zone_id = int(value)
            except ValueError:
                info.zone_id = None
        elif key == "hosturl":
            info.host = value or None
        elif key == "referrerurl":
            info.referrer = value or None
    return info


def normalize_stream_name(raw: str) -> str | None:
    """`:Zone.Identifier:$DATA` → `Zone.Identifier`. The default `::$DATA` stream is dropped."""
    name = raw.strip().removeprefix(":")
    if name.casefold().endswith(":$data"):
        name = name[: -len(":$data")]
    return name or None


def format_file_id(index_high: int, index_low: int) -> str:
    value = ((index_high & 0xFFFFFFFF) << 32) | (index_low & 0xFFFFFFFF)
    return f"{value:016x}"


def extended_path(path: str, *, platform: str | None = None) -> str:
    """`\\\\?\\` prefix used only when *opening* a Windows path. Stored paths stay as found."""
    which = os.name if platform is None else platform
    if which != "nt":
        return path
    if path.startswith("\\\\?\\"):
        return path
    if path.startswith("\\\\"):
        return "\\\\?\\UNC\\" + path[2:]
    return "\\\\?\\" + path


def metadata_from_stat(st: os.stat_result) -> FsMetadata:
    blocks = getattr(st, "st_blocks", None)
    return FsMetadata(
        size=int(st.st_size),
        allocated_size=None if blocks is None else int(blocks) * 512,
        mtime=float(st.st_mtime),
        ctime=float(st.st_ctime),
        atime=float(st.st_atime),
        is_dir=stat.S_ISDIR(st.st_mode),
        is_reparse_point=stat.S_ISLNK(st.st_mode),
        file_id=str(st.st_ino),
        hard_links=int(st.st_nlink),
    )


def signals_from_raw(raw: RawNtfs) -> FsMetadata:
    ads: list[str] = []
    for raw_name in raw.stream_names:
        name = normalize_stream_name(raw_name)
        if name and name not in ads:
            ads.append(name)
    zone_bytes: bytes | None = None
    for key, payload in raw.streams.items():
        if normalize_stream_name(key) == "Zone.Identifier" or key == "Zone.Identifier":
            zone_bytes = payload
            break
    zone = ZoneInfo()
    if zone_bytes is not None:
        zone = parse_zone_identifier(zone_bytes.decode("utf-8-sig", "replace"))
    return FsMetadata(
        attributes=raw.attributes,
        is_reparse_point=bool(raw.attributes & FILE_ATTRIBUTE_REPARSE_POINT),
        is_offline=bool(raw.attributes & FILE_ATTRIBUTE_OFFLINE),
        file_id=None if raw.n_links is None else format_file_id(raw.index_high, raw.index_low),
        hard_links=raw.n_links,
        owner_sid=raw.owner_sid,
        zone_id=zone.zone_id,
        zone_host=zone.host,
        zone_referrer=zone.referrer,
        ads_names=ads,
        allocated_size=raw.allocated_size,
        link_target=raw.link_target,
    )


def overlay_ntfs(base: FsMetadata, nt: FsMetadata) -> FsMetadata:
    """Keep size and timestamps from stat; replace them with NTFS signals when present."""
    base.attributes = nt.attributes
    base.is_reparse_point = nt.is_reparse_point or base.is_reparse_point
    base.is_offline = nt.is_offline
    if nt.file_id is not None:
        base.file_id = nt.file_id
    if nt.hard_links is not None:
        base.hard_links = nt.hard_links
    base.owner_sid = nt.owner_sid
    base.owner_name = nt.owner_name
    base.zone_id = nt.zone_id
    base.zone_host = nt.zone_host
    base.zone_referrer = nt.zone_referrer
    base.ads_names = list(nt.ads_names)
    if nt.allocated_size is not None:
        base.allocated_size = nt.allocated_size
    if nt.link_target:
        base.link_target = nt.link_target
    return base


class PosixMetadataCollector:
    """Inode, link count and symlink target. No SID and no alternate streams."""

    def enrich(self, path: str, st: os.stat_result | None) -> FsMetadata:
        if st is None:
            return FsMetadata()
        meta = metadata_from_stat(st)
        if meta.is_reparse_point:
            try:
                meta.link_target = os.readlink(path)
            except (OSError, ValueError):
                meta.link_target = None
        return meta


class WindowsMetadataCollector:
    """Translate a read-only Win32 query into FsMetadata. `api` supplies the query."""

    def __init__(self, api: NtfsApi) -> None:
        self._api = api

    def enrich(self, path: str, st: os.stat_result | None) -> FsMetadata:
        base = metadata_from_stat(st) if st is not None else FsMetadata()
        return overlay_ntfs(base, signals_from_raw(self._api.read(path)))


def _safe_readlink(path: str) -> str | None:
    """Link target or None. Windows raises ValueError for reparse points that are
    not symlinks or junctions (cloud placeholders, AppX links, WOF files)."""
    try:
        return os.readlink(path)
    except (OSError, ValueError):
        return None


class PyWin32Api:
    """Read-only pywin32 calls. Not executed by the Linux test suite.

    Handles are opened with GENERIC_READ, FILE_SHARE_READ | WRITE | DELETE,
    OPEN_EXISTING, and FILE_FLAG_OPEN_REPARSE_POINT so junctions are not followed
    and no stream is created. Missing Zone.Identifier is empty data, not an error.
    """

    def __init__(self) -> None:
        try:
            import pywintypes
            import win32file
            import win32security
        except ImportError as exc:
            raise NtfsUnavailable("pywin32 is required to read NTFS metadata on Windows") from exc
        self._file = win32file
        self._sec = win32security
        self._wintypes = pywintypes

    def read(self, path: str) -> RawNtfs:
        open_path = extended_path(path)
        handle = self._open_read(open_path)
        try:
            info = self._file.GetFileInformationByHandle(handle)
            owner = self._owner_sid(handle)
        finally:
            handle.Close()
        attributes = int(info[0])
        names, streams = self._streams(open_path)
        link_target = _safe_readlink(path) if attributes & FILE_ATTRIBUTE_REPARSE_POINT else None
        return RawNtfs(
            attributes=attributes,
            owner_sid=owner,
            n_links=int(info[7]),
            index_high=int(info[8]),
            index_low=int(info[9]),
            stream_names=names,
            streams=streams,
            link_target=link_target,
        )

    def _open_read(self, open_path: str):
        share = self._file.FILE_SHARE_READ | self._file.FILE_SHARE_WRITE | self._file.FILE_SHARE_DELETE
        flags = self._file.FILE_FLAG_BACKUP_SEMANTICS | self._file.FILE_FLAG_OPEN_REPARSE_POINT
        try:
            return self._file.CreateFileW(
                open_path,
                self._file.GENERIC_READ,
                share,
                None,
                self._file.OPEN_EXISTING,
                flags,
                None,
            )
        except self._wintypes.error as exc:
            raise self._translate(exc) from exc

    def _owner_sid(self, handle) -> str | None:
        try:
            descriptor = self._sec.GetSecurityInfo(
                handle,
                self._sec.SE_FILE_OBJECT,
                self._sec.OWNER_SECURITY_INFORMATION,
            )
        except self._wintypes.error as exc:
            raise self._translate(exc) from exc
        sid = descriptor.GetSecurityDescriptorOwner()
        if sid is None:
            return None
        return self._sec.ConvertSidToStringSid(sid)

    def _streams(self, open_path: str) -> tuple[list[str], dict[str, bytes]]:
        try:
            found = self._file.FindStreams(open_path)
        except self._wintypes.error as exc:
            # Non-NTFS volumes do not implement stream enumeration. Access denied does not.
            if getattr(exc, "winerror", None) == _ERROR_ACCESS_DENIED:
                raise self._translate(exc) from exc
            return [], {}
        names: list[str] = []
        has_zone = False
        for item in found:
            name = item[1] if isinstance(item, tuple) else str(item)
            names.append(str(name))
            if normalize_stream_name(str(name)) == "Zone.Identifier":
                has_zone = True
        streams: dict[str, bytes] = {}
        if has_zone:
            payload = self._read_zone(open_path + ":Zone.Identifier")
            if payload is not None:
                streams["Zone.Identifier"] = payload
        return names, streams

    def _read_zone(self, stream_path: str) -> bytes | None:
        share = self._file.FILE_SHARE_READ | self._file.FILE_SHARE_WRITE | self._file.FILE_SHARE_DELETE
        try:
            handle = self._file.CreateFileW(
                stream_path,
                self._file.GENERIC_READ,
                share,
                None,
                self._file.OPEN_EXISTING,
                self._file.FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        except self._wintypes.error as exc:
            if getattr(exc, "winerror", None) in (_ERROR_FILE_NOT_FOUND, _ERROR_PATH_NOT_FOUND):
                return None
            raise self._translate(exc) from exc
        try:
            chunks: list[bytes] = []
            while True:
                _hr, data = self._file.ReadFile(handle, 65536)
                if not data:
                    break
                chunks.append(bytes(data))
        finally:
            handle.Close()
        return b"".join(chunks)

    @staticmethod
    def _translate(exc: BaseException) -> OSError:
        winerror = getattr(exc, "winerror", None)
        message = getattr(exc, "strerror", None) or str(exc)
        if winerror == _ERROR_ACCESS_DENIED:
            return PermissionError(message)
        return OSError(message)


def default_metadata_collector() -> PosixMetadataCollector | WindowsMetadataCollector:
    if os.name == "nt":
        return WindowsMetadataCollector(PyWin32Api())
    return PosixMetadataCollector()
