"""Read-only filesystem walk (FINAL_PLAN.md §4.1 module 2, §2 rules 1, 7 and 12).

The walker uses os.scandir and never follows symlinks, junctions or a directory
whose volume id differs from the source root. File bytes are read through a
read-only descriptor. On Linux that descriptor is opened with O_NOATIME when
the process is allowed to, so the read does not stamp the file's access time.
On Windows paths are normalised with `\\\\?\\` before filesystem calls so paths
longer than MAX_PATH (260 chars) are scanned safely without modifying stored paths.
"""

from __future__ import annotations

import concurrent.futures
import ctypes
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
    extended_path,
    metadata_from_stat,
)
from .recycle import parse_recycle_i
from .walk_policy import WalkPolicy, default_walk_policy, needs_content_open, should_prune_dir

_HEADER_BYTES = 4096
_READ_CHUNK = 1024 * 1024
_QUICK_HASH_SAMPLE_BYTES = 64 * 1024
_QUICK_HASH_FULL_THRESHOLD = _QUICK_HASH_SAMPLE_BYTES * 4  # 256 KiB
_DEFAULT_IO_WORKERS = 4

Collector = PosixMetadataCollector | WindowsMetadataCollector
ScandirFn = Callable[[str], Iterator[os.DirEntry[str]]]
VolumeOf = Callable[[str], int]


def open_read_only(path: str) -> BinaryIO:
    """Open `path` for reading. Never uses a write flag."""
    io_path = extended_path(path)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    noatime = getattr(os, "O_NOATIME", 0)
    if noatime:
        try:
            fd = os.open(io_path, flags | noatime)
        except OSError as exc:
            # EPERM: O_NOATIME is restricted to the owner. EACCES is a real denial.
            if exc.errno != errno.EPERM:
                raise
            fd = os.open(io_path, flags)
    else:
        fd = os.open(io_path, flags)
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
    try:
        if volume_of(entry.path) != root_dev:
            return "other_volume"
    except PermissionError:
        return "denied"
    except OSError:
        return "error"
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
    io_workers: int = 1,
) -> Iterator[FileRecord]:
    """Yield a record for the source root and every entry under it.

    `skip_paths` are files already stored by an earlier pass. They are not
    opened again. Directories are still listed so a resumed scan can see new
    children. Paths are the clean paths relative to `source`; `\\\\?\\` is
    applied only when calling OS I/O APIs.

    `read_content=False` never opens file bytes (metadata / path inventory only).
    `policy` defers opens under bulk trees and for known binary extensions when
    `read_content=True` (single walk, dual-phase content signals).
    `io_workers > 1` parallelises content reads in bounded batches while
    preserving deterministic yield order.
    """
    root = os.path.abspath(source)
    meta_source = collector or default_metadata_collector()
    opener = open_binary or open_read_only
    volumes = volume_of or _device
    listing = scandir or _default_scandir
    root_dev = volumes(root)
    skip = skip_paths or set()
    walk_policy = policy or default_walk_policy()
    workers = max(1, int(io_workers))

    raw_iter = _walk(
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
        defer_signal_reads=(workers > 1),
    )
    if workers <= 1:
        yield from raw_iter
        return

    yield from _resolve_parallel_signals(
        raw_iter,
        sha256=sha256,
        opener=opener,
        workers=workers,
    )


def count_files(
    source: Path | str,
    *,
    scandir: ScandirFn | None = None,
    policy: WalkPolicy | None = None,
    on_directory: Callable[[], None] | None = None,
) -> int:
    """Count the non-directory records `iter_records` will yield, reading no metadata.

    Only directory listings are read, so the count is cheap next to the walk. It
    follows the walk rules: symlinks, junctions and other-volume points count as
    one record and are not entered; pruned directories contribute nothing; a
    directory that cannot be listed contributes nothing. `on_directory` runs
    before each listing, so a caller can pause or stop a long count there.
    """
    root = os.path.abspath(source)
    listing = scandir or _default_scandir
    walk_policy = policy or default_walk_policy()
    total = 0
    pending = [root]
    while pending:
        directory = pending.pop()
        if on_directory is not None:
            on_directory()
        iterator = None
        try:
            iterator = listing(directory)
            entries = list(iterator)
        except (PermissionError, OSError):
            continue
        finally:
            close = getattr(iterator, "close", None)
            if callable(close):
                close()
        for entry in entries:
            try:
                if entry.is_symlink() or _is_junction(entry):
                    total += 1
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if not should_prune_dir(entry.name, walk_policy):
                        pending.append(_strip_extended_prefix(entry.path))
                    continue
            except OSError:
                total += 1
                continue
            total += 1
    return total


def _default_scandir(directory: str) -> Iterator[os.DirEntry[str]]:
    return os.scandir(extended_path(directory))


def _strip_extended_prefix(path: str) -> str:
    if path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path[8:]
    if path.startswith("\\\\?\\"):
        return path[4:]
    return path


def _device(path: str) -> int:
    io_path = extended_path(path)
    st = os.lstat(io_path)
    if st.st_dev:
        return st.st_dev
    if os.name == "nt":
        win_vol = _windows_volume_serial(io_path)
        if win_vol is not None:
            return win_vol
    return st.st_dev


def _windows_volume_serial(io_path: str) -> int | None:
    """Resolve volume serial on Windows so NTFS volume mount points are detected."""
    try:
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        buf_len = max(len(io_path) + 16, 260)
        vol_mount = ctypes.create_unicode_buffer(buf_len)
        if not kernel32.GetVolumePathNameW(ctypes.c_wchar_p(io_path), vol_mount, buf_len):
            return None
        serial = ctypes.c_uint32(0)
        max_comp = ctypes.c_uint32(0)
        fs_flags = ctypes.c_uint32(0)
        ok = kernel32.GetVolumeInformationW(
            vol_mount,
            None,
            0,
            ctypes.byref(serial),
            ctypes.byref(max_comp),
            ctypes.byref(fs_flags),
            None,
            0,
        )
        if not ok:
            return None
        return int(serial.value)
    except Exception:  # noqa: BLE001
        return None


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
    *,
    defer_signal_reads: bool = False,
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
            defer_signal_reads=defer_signal_reads,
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
    *,
    defer_signal_reads: bool = False,
) -> Iterator[FileRecord]:
    clean_path = _strip_extended_prefix(entry.path)
    kind = entry_disposition(entry, root_dev, volume_of)
    if kind == "dir":
        if should_prune_dir(entry.name, policy):
            rec = _directory_record(clean_path, root, collector, None)
            rec.evidence["walk_pruned"] = True
            yield rec
            return
        yield from _walk(
            clean_path,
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
            defer_signal_reads=defer_signal_reads,
        )
        return
    if clean_path in skip:
        return
    if kind == "reparse":
        yield _reparse_record(entry, clean_path, root, collector)
        return
    if kind == "denied":
        yield _unstatable_record(clean_path, entry.name, root, "UNSCANNED_ACCESS_DENIED")
        return
    if kind == "error":
        yield _unstatable_record(clean_path, entry.name, root, "UNSCANNED_READ_ERROR")
        return
    if kind == "other_volume":
        yield _other_volume_record(entry, clean_path, root, collector)
        return
    yield _file_record(
        entry,
        clean_path,
        root,
        collector,
        sha256,
        opener,
        read_content,
        policy,
        force_content,
        defer_signal_reads=defer_signal_reads,
    )


def _directory_record(directory: str, root: str, collector: Collector, list_error: str | None) -> FileRecord:
    try:
        st: os.stat_result | None = os.lstat(extended_path(directory))
    except OSError:
        st = None
    meta, error = _enrich(collector, directory, st)
    meta.is_dir = True if st is None or not meta.is_reparse_point else meta.is_dir
    if st is not None and stat.S_ISDIR(st.st_mode):
        meta.is_dir = True
    return _make_record(root, directory, meta, scan_error=list_error or error)


def _reparse_record(entry: os.DirEntry[str], clean_path: str, root: str, collector: Collector) -> FileRecord:
    try:
        st: os.stat_result | None = entry.stat(follow_symlinks=False)
    except OSError:
        st = None
    meta, error = _enrich(collector, clean_path, st)
    meta.is_reparse_point = True
    meta.is_dir = False
    if not meta.link_target:
        try:
            meta.link_target = os.readlink(extended_path(clean_path))
        except (OSError, ValueError):
            # Windows raises ValueError for reparse points readlink does not know.
            meta.link_target = None
    return _make_record(root, clean_path, meta, scan_error=error or "UNSCANNED_REPARSE_POINT")


def _other_volume_record(entry: os.DirEntry[str], clean_path: str, root: str, collector: Collector) -> FileRecord:
    try:
        st: os.stat_result | None = entry.stat(follow_symlinks=False)
    except OSError:
        st = None
    meta, error = _enrich(collector, clean_path, st)
    record = _make_record(root, clean_path, meta, scan_error=error or "UNSCANNED_UNSUPPORTED")
    record.evidence["reason"] = "other_volume"
    return record


def _unstatable_record(clean_path: str, name: str, root: str, scan_error: str) -> FileRecord:
    meta = FsMetadata()
    return _make_record(root, clean_path, meta, scan_error=scan_error, name=name)


def _file_record(
    entry: os.DirEntry[str],
    clean_path: str,
    root: str,
    collector: Collector,
    sha256: bool,
    opener: Callable[[str], BinaryIO],
    read_content: bool,
    policy: WalkPolicy,
    force_content: bool = False,
    *,
    defer_signal_reads: bool = False,
) -> FileRecord:
    try:
        st: os.stat_result | None = entry.stat(follow_symlinks=False)
    except OSError:
        st = None
    meta, error = _enrich(collector, clean_path, st)
    if error or meta.is_reparse_point:
        if meta.is_reparse_point and not error:
            error = "UNSCANNED_REPARSE_POINT"
        return _make_record(root, clean_path, meta, scan_error=error, name=entry.name)
    rel = _rel(root, clean_path)
    ext = _extension(entry.name)
    policy_open = needs_content_open(rel, entry.name, ext, policy)
    open_bytes = read_content and (force_content or policy_open)
    if not open_bytes:
        record = _make_record(
            root,
            clean_path,
            meta,
            scan_error=None,
            name=entry.name,
            magic_type=_magic_from_ext(ext) if read_content else None,
        )
        if read_content:
            record.evidence["content_deferred"] = True
        return record

    record = _make_record(root, clean_path, meta, scan_error=None, name=entry.name)
    # A hash forced past the walk policy is still not a content candidate.
    if force_content and not policy_open:
        record.evidence["content_deferred"] = True

    if defer_signal_reads:
        record.evidence["_pending_signal_read"] = True
        return record

    _populate_file_signals(record, sha256=sha256, opener=opener)
    return record


def _populate_file_signals(record: FileRecord, *, sha256: bool, opener: Callable[[str], BinaryIO]) -> None:
    record.evidence.pop("_pending_signal_read", None)
    try:
        header, quick, digest = _read_signals(record.path, size=record.size, sha256=sha256, opener=opener)
    except PermissionError:
        record.scan_error = "UNSCANNED_ACCESS_DENIED"
        return
    except OSError:
        record.scan_error = "UNSCANNED_READ_ERROR"
        return
    magic, mismatch = detect_type(header, record.ext)
    record.magic_type = magic
    record.ext_mismatch = mismatch
    record.entropy = shannon_entropy(header)
    record.quick_hash = quick
    record.sha256 = digest
    _annotate_recycle(record, header)


def _resolve_parallel_signals(
    records: Iterator[FileRecord],
    *,
    sha256: bool,
    opener: Callable[[str], BinaryIO],
    workers: int,
) -> Iterator[FileRecord]:
    batch_limit = max(workers * 8, 32)
    buffer: list[FileRecord] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="dk-io") as pool:
        for rec in records:
            buffer.append(rec)
            if len(buffer) >= batch_limit:
                yield from _flush_signal_batch(buffer, pool=pool, sha256=sha256, opener=opener)
                buffer.clear()
        if buffer:
            yield from _flush_signal_batch(buffer, pool=pool, sha256=sha256, opener=opener)


def _flush_signal_batch(
    buffer: list[FileRecord],
    *,
    pool: concurrent.futures.ThreadPoolExecutor,
    sha256: bool,
    opener: Callable[[str], BinaryIO],
) -> Iterator[FileRecord]:
    futures = [
        pool.submit(_populate_file_signals, rec, sha256=sha256, opener=opener)
        for rec in buffer
        if rec.evidence.get("_pending_signal_read")
    ]
    for fut in futures:
        fut.result()
    yield from buffer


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
        "msi": "ole",  # so the Authenticode check still reads an installer it never opened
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


def _read_signals(
    path: str,
    *,
    size: int | None = None,
    sha256: bool,
    opener: Callable[[str], BinaryIO],
) -> tuple[bytes, str, str | None]:
    """Read header and compute quick_hash (and optional full sha256).

    When `sha256` is False and the file is larger than 256 KiB, `quick_hash`
    hashes size + head/middle/tail 64 KiB windows instead of streaming the
    entire file, avoiding multi-gigabyte I/O on large media/ISO/backup files.
    """
    hasher = xxhash.xxh64()
    digest = hashlib.sha256() if sha256 else None
    header = bytearray()
    with opener(path) as handle:
        known_size = size
        if known_size is None:
            try:
                known_size = os.fstat(handle.fileno()).st_size
            except (OSError, AttributeError, ValueError):
                known_size = None

        if not sha256 and known_size is not None and known_size > _QUICK_HASH_FULL_THRESHOLD:
            head = handle.read(_QUICK_HASH_SAMPLE_BYTES)
            header += head[:_HEADER_BYTES]
            hasher.update(known_size.to_bytes(8, "little", signed=False))
            hasher.update(head)

            mid_offset = max(_QUICK_HASH_SAMPLE_BYTES, (known_size // 2) - (_QUICK_HASH_SAMPLE_BYTES // 2))
            handle.seek(mid_offset)
            hasher.update(handle.read(_QUICK_HASH_SAMPLE_BYTES))

            tail_offset = max(mid_offset + _QUICK_HASH_SAMPLE_BYTES, known_size - _QUICK_HASH_SAMPLE_BYTES)
            if tail_offset < known_size:
                handle.seek(tail_offset)
                hasher.update(handle.read(_QUICK_HASH_SAMPLE_BYTES))
            return bytes(header), hasher.hexdigest(), None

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
    """Relative POSIX-style path, compared as strings.

    os.path.relpath() calls abspath(), and on Windows abspath() rewrites names
    reserved by the DOS device layer (CON, PRN, AUX, NUL, COM1..9, LPT1..9,
    also with an extension) to ``\\\\.\\nul``. A partition copied from Linux or
    written through ``\\\\?\\`` can contain such files; relpath() then sees a
    different "mount" and raises ValueError, aborting the whole scan.
    """
    base = root.rstrip("\\/")
    prefix = base + os.sep
    trimmed_path = path.rstrip("\\/")
    if trimmed_path.casefold() == base.casefold():
        return ""
    if path[:len(prefix)].casefold() == prefix.casefold():
        return path[len(prefix):].replace("\\", "/")
    rel = os.path.relpath(path, root)
    if rel == ".":
        return ""
    return rel.replace("\\", "/")


def _extension(name: str) -> str:
    if name.startswith(".") and name.count(".") == 1:
        return ""
    suffix = os.path.splitext(name)[1]
    return suffix[1:].casefold() if suffix else ""
