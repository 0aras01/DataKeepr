"""Read-only filesystem walk (FINAL_PLAN.md §4.1 module 2, §2 rules 1, 7 and 12).

The walker uses os.scandir and never follows symlinks, junctions or a directory
whose volume id differs from the source root. File bytes are read through a
read-only descriptor. On Linux that descriptor is opened with O_NOATIME when
the process is allowed to, so the read does not stamp the file's access time.
"""

from __future__ import annotations

import errno
import hashlib
import os
import stat
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import BinaryIO

import xxhash

from .detector import detect_type, shannon_entropy
from .models import FileRecord
from .ntfs import (
    FsMetadata,
    PosixMetadataCollector,
    WindowsMetadataCollector,
    default_metadata_collector,
    metadata_from_stat,
)
from .recycle import parse_recycle_i
from .walk_policy import WalkPolicy, default_walk_policy, needs_content_open, should_prune_dir

_HEADER_BYTES = 4096
_READ_CHUNK = 1024 * 1024

Collector = PosixMetadataCollector | WindowsMetadataCollector
ScandirFn = Callable[[str], Iterator[os.DirEntry[str]]]
VolumeOf = Callable[[str], int]


def open_read_only(path: str) -> BinaryIO:
    """Open `path` for reading. Never uses a write flag."""
    flags = os.O_RDONLY
    noatime = getattr(os, "O_NOATIME", 0)
    if noatime:
        try:
            fd = os.open(path, flags | noatime)
        except OSError as exc:
            # EPERM: O_NOATIME is restricted to the owner. EACCES is a real denial.
            if exc.errno != errno.EPERM:
                raise
            fd = os.open(path, flags)
    else:
        fd = os.open(path, flags)
    return os.fdopen(fd, "rb", closefd=True)


def entry_disposition(entry: os.DirEntry[str], root_dev: int, volume_of: VolumeOf) -> str:
    """How the walker treats one directory entry.

    `reparse` and `other_volume` are recorded and not entered. `denied` and
    `error` are recorded as unscanned. `dir` is entered. `file` is read.
    """
    try:
        if entry.is_symlink() or _is_junction(entry):
            return "reparse"
        st = entry.stat(follow_symlinks=False)
    except PermissionError:
        return "denied"
    except OSError:
        return "error"
    if volume_of(entry.path) != root_dev:
        return "other_volume"
    if stat.S_ISDIR(st.st_mode):
        return "dir"
    return "file"


def iter_records(
    source: Path | str,
    *,
    collector: Collector | None = None,
    sha256: bool = False,
    skip_paths: set[str] | None = None,
    open_binary: Callable[[str], BinaryIO] | None = None,
    volume_of: VolumeOf | None = None,
    scandir: ScandirFn | None = None,
    read_content: bool = True,
    policy: WalkPolicy | None = None,
    force_content: bool = False,
) -> Iterator[FileRecord]:
    """Yield a record for the source root and every entry under it.

    `skip_paths` are files already stored by an earlier pass. They are not
    opened again. Directories are still listed so a resumed scan can see new
    children. Paths are the absolute paths os.scandir returns; nothing is resolved
    through a link.

    `read_content=False` never opens file bytes (metadata / path inventory only).
    `policy` defers opens under bulk trees and for known binary extensions when
    `read_content=True` (single walk, dual-phase content signals).
    """
    root = os.path.abspath(source)
    meta_source = collector or default_metadata_collector()
    opener = open_binary or open_read_only
    volumes = volume_of or _device
    listing = scandir or os.scandir
    root_dev = volumes(root)
    skip = skip_paths or set()
    walk_policy = policy or default_walk_policy()
    yield from _walk(
        root,
        root,
        meta_source,
        sha256,
        skip,
        opener,
        volumes,
        listing,
        root_dev,
        read_content,
        walk_policy,
        force_content,
    )


def _device(path: str) -> int:
    return os.lstat(path).st_dev


def _is_junction(entry: os.DirEntry[str]) -> bool:
    fn = getattr(entry, "is_junction", None)
    if not callable(fn):
        return False
    try:
        return bool(fn())
    except OSError:
        return False


def _walk(
    directory: str,
    root: str,
    collector: Collector,
    sha256: bool,
    skip: set[str],
    opener: Callable[[str], BinaryIO],
    volume_of: VolumeOf,
    scandir: ScandirFn,
    root_dev: int,
    read_content: bool,
    policy: WalkPolicy,
    force_content: bool = False,
) -> Iterator[FileRecord]:
    list_error: str | None = None
    entries: list[os.DirEntry[str]] = []
    try:
        iterator = scandir(directory)
    except PermissionError:
        list_error = "UNSCANNED_ACCESS_DENIED"
    except OSError:
        list_error = "UNSCANNED_READ_ERROR"
    else:
        with iterator:
            entries = list(iterator)
    # Always re-yield the directory. A resumed scan must clear an earlier listing
    # error once the directory can be read; file content still honours skip_paths.
    yield _directory_record(directory, root, collector, list_error)
    if list_error:
        return
    for entry in entries:
        yield from _visit(
            entry,
            root,
            collector,
            sha256,
            skip,
            opener,
            volume_of,
            scandir,
            root_dev,
            read_content,
            policy,
            force_content,
        )


def _visit(
    entry: os.DirEntry[str],
    root: str,
    collector: Collector,
    sha256: bool,
    skip: set[str],
    opener: Callable[[str], BinaryIO],
    volume_of: VolumeOf,
    scandir: ScandirFn,
    root_dev: int,
    read_content: bool,
    policy: WalkPolicy,
    force_content: bool = False,
) -> Iterator[FileRecord]:
    path = entry.path
    kind = entry_disposition(entry, root_dev, volume_of)
    if kind == "dir":
        if should_prune_dir(entry.name, policy):
            rec = _directory_record(path, root, collector, None)
            rec.evidence["walk_pruned"] = True
            yield rec
            return
        yield from _walk(
            path,
            root,
            collector,
            sha256,
            skip,
            opener,
            volume_of,
            scandir,
            root_dev,
            read_content,
            policy,
            force_content,
        )
        return
    if path in skip:
        return
    if kind == "reparse":
        yield _reparse_record(entry, root, collector)
        return
    if kind == "denied":
        yield _unstatable_record(entry, root, "UNSCANNED_ACCESS_DENIED")
        return
    if kind == "error":
        yield _unstatable_record(entry, root, "UNSCANNED_READ_ERROR")
        return
    if kind == "other_volume":
        yield _other_volume_record(entry, root, collector)
        return
    yield _file_record(entry, root, collector, sha256, opener, read_content, policy, force_content)


def _directory_record(directory: str, root: str, collector: Collector, list_error: str | None) -> FileRecord:
    try:
        st: os.stat_result | None = os.lstat(directory)
    except OSError:
        st = None
    meta, error = _enrich(collector, directory, st)
    meta.is_dir = True if st is None or not meta.is_reparse_point else meta.is_dir
    if st is not None and stat.S_ISDIR(st.st_mode):
        meta.is_dir = True
    return _make_record(root, directory, meta, scan_error=list_error or error)


def _reparse_record(entry: os.DirEntry[str], root: str, collector: Collector) -> FileRecord:
    try:
        st: os.stat_result | None = entry.stat(follow_symlinks=False)
    except OSError:
        st = None
    meta, error = _enrich(collector, entry.path, st)
    meta.is_reparse_point = True
    meta.is_dir = False
    if not meta.link_target:
        try:
            meta.link_target = os.readlink(entry.path)
        except OSError:
            meta.link_target = None
    return _make_record(root, entry.path, meta, scan_error=error or "UNSCANNED_REPARSE_POINT")


def _other_volume_record(entry: os.DirEntry[str], root: str, collector: Collector) -> FileRecord:
    try:
        st: os.stat_result | None = entry.stat(follow_symlinks=False)
    except OSError:
        st = None
    meta, error = _enrich(collector, entry.path, st)
    record = _make_record(root, entry.path, meta, scan_error=error or "UNSCANNED_UNSUPPORTED")
    record.evidence["reason"] = "other_volume"
    return record


def _unstatable_record(entry: os.DirEntry[str], root: str, scan_error: str) -> FileRecord:
    meta = FsMetadata()
    return _make_record(root, entry.path, meta, scan_error=scan_error, name=entry.name)


def _file_record(
    entry: os.DirEntry[str],
    root: str,
    collector: Collector,
    sha256: bool,
    opener: Callable[[str], BinaryIO],
    read_content: bool,
    policy: WalkPolicy,
    force_content: bool = False,
) -> FileRecord:
    try:
        st: os.stat_result | None = entry.stat(follow_symlinks=False)
    except OSError:
        st = None
    meta, error = _enrich(collector, entry.path, st)
    if error or meta.is_reparse_point:
        if meta.is_reparse_point and not error:
            error = "UNSCANNED_REPARSE_POINT"
        return _make_record(root, entry.path, meta, scan_error=error, name=entry.name)
    rel = _rel(root, entry.path)
    ext = _extension(entry.name)
    policy_open = needs_content_open(rel, entry.name, ext, policy)
    open_bytes = read_content and (force_content or policy_open)
    if not open_bytes:
        record = _make_record(
            root,
            entry.path,
            meta,
            scan_error=None,
            name=entry.name,
            magic_type=_magic_from_ext(ext) if read_content else None,
        )
        if read_content:
            record.evidence["content_deferred"] = True
        return record
    try:
        header, quick, digest = _read_signals(entry.path, sha256=sha256, opener=opener)
    except PermissionError:
        return _make_record(root, entry.path, meta, scan_error="UNSCANNED_ACCESS_DENIED", name=entry.name)
    except OSError:
        return _make_record(root, entry.path, meta, scan_error="UNSCANNED_READ_ERROR", name=entry.name)
    magic, mismatch = detect_type(header, ext)
    record = _make_record(
        root,
        entry.path,
        meta,
        scan_error=None,
        name=entry.name,
        magic_type=magic,
        ext_mismatch=mismatch,
        entropy=shannon_entropy(header),
        quick_hash=quick,
        sha256=digest,
    )
    # A hash forced past the walk policy is still not a content candidate.
    if force_content and not policy_open:
        record.evidence["content_deferred"] = True
    _annotate_recycle(record, header)
    return record


def _magic_from_ext(ext: str) -> str | None:
    """Cheap type label when content open is deferred for known binaries."""
    mapping = {
        "dll": "pe",
        "exe": "pe",
        "sys": "pe",
        "drv": "pe",
        "ocx": "pe",
        "cpl": "pe",
        "efi": "pe",
        "so": "elf",
        "dylib": "mach-o",
    }
    return mapping.get(ext.casefold())


def _enrich(collector: Collector, path: str, st: os.stat_result | None) -> tuple[FsMetadata, str | None]:
    try:
        return collector.enrich(path, st), None
    except PermissionError:
        meta = FsMetadata() if st is None else metadata_from_stat(st)
        return meta, "UNSCANNED_ACCESS_DENIED"
    except OSError:
        meta = FsMetadata() if st is None else metadata_from_stat(st)
        return meta, "UNSCANNED_READ_ERROR"


def _read_signals(path: str, *, sha256: bool, opener: Callable[[str], BinaryIO]) -> tuple[bytes, str, str | None]:
    hasher = xxhash.xxh64()
    digest = hashlib.sha256() if sha256 else None
    header = bytearray()
    with opener(path) as handle:
        while True:
            chunk = handle.read(_READ_CHUNK)
            if not chunk:
                break
            if len(header) < _HEADER_BYTES:
                header += chunk[: _HEADER_BYTES - len(header)]
            hasher.update(chunk)
            if digest is not None:
                digest.update(chunk)
    return bytes(header), hasher.hexdigest(), None if digest is None else digest.hexdigest()


def _make_record(
    root: str,
    path: str,
    meta: FsMetadata,
    *,
    scan_error: str | None,
    name: str | None = None,
    magic_type: str | None = None,
    ext_mismatch: bool = False,
    entropy: float | None = None,
    quick_hash: str | None = None,
    sha256: str | None = None,
) -> FileRecord:
    file_name = name if name is not None else os.path.basename(path)
    evidence: dict[str, object] = {"ctime_meaning": "creation" if os.name == "nt" else "inode_change"}
    if meta.link_target:
        evidence["link_target"] = meta.link_target
    if meta.zone_referrer:
        evidence["zone_referrer"] = meta.zone_referrer
    return FileRecord(
        path=path,
        rel_path=_rel(root, path),
        name=file_name,
        ext=_extension(file_name),
        is_dir=meta.is_dir,
        size=meta.size,
        allocated_size=meta.allocated_size,
        mtime=meta.mtime,
        ctime=meta.ctime,
        atime=meta.atime,
        attributes=meta.attributes,
        is_reparse_point=meta.is_reparse_point,
        is_offline=meta.is_offline,
        file_id=meta.file_id,
        hard_links=meta.hard_links,
        owner_sid=meta.owner_sid,
        owner_name=meta.owner_name,
        zone_id=meta.zone_id,
        zone_host=meta.zone_host,
        ads_names=list(meta.ads_names),
        magic_type=magic_type,
        ext_mismatch=ext_mismatch,
        entropy=entropy,
        quick_hash=quick_hash,
        sha256=sha256,
        scan_error=scan_error,
        evidence=evidence,
    )


def _annotate_recycle(record: FileRecord, header: bytes) -> None:
    """Surface $Recycle.Bin files and, for `$I` records, the original path."""
    parts = [part.casefold() for part in record.rel_path.replace("\\", "/").split("/") if part]
    if "$recycle.bin" not in parts or parts[-1] == "$recycle.bin":
        return
    if record.scan_error is None:
        record.scan_error = "RECYCLE_BIN"
    if record.name.casefold().startswith("$i"):
        info = parse_recycle_i(header)
        if info is not None:
            record.evidence["recycle_original_path"] = info.original_path
            record.evidence["recycle_original_size"] = info.original_size


def _rel(root: str, path: str) -> str:
    rel = os.path.relpath(path, root)
    if rel == ".":
        return ""
    return rel.replace("\\", "/")


def _extension(name: str) -> str:
    if name.startswith(".") and name.count(".") == 1:
        return ""
    suffix = os.path.splitext(name)[1]
    return suffix[1:].casefold() if suffix else ""
