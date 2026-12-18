"""Read-only filesystem walk (FINAL_PLAN.md §2 rules 1, 7 and 12, §4.1 module 2)."""

import hashlib
import os
import stat
import sys
from pathlib import Path

import xxhash

from partition_auditor.ntfs import PosixMetadataCollector
from partition_auditor.scanner import _reparse_record, entry_disposition, iter_records, open_read_only
from tests.fs_snapshot import content_snapshot, metadata_snapshot


def _src(tmp_path: Path) -> Path:
    source = tmp_path / "part"
    source.mkdir()
    return source


def test_entry_disposition_does_not_descend_reparse_or_other_volumes():
    def entry(*, symlink=False, junction=False, mode=stat.S_IFREG, error=None, path="x"):
        class _Entry:
            def is_symlink(self):
                return symlink

            def is_junction(self):
                return junction

            def stat(self, follow_symlinks=True):
                if error:
                    raise error
                return os.stat_result((mode, 1, 1, 1, 0, 0, 0, 0, 0, 0))

        _Entry.path = path
        return _Entry()

    assert entry_disposition(entry(symlink=True), root_dev=1, volume_of=lambda _p: 1) == "reparse"
    assert entry_disposition(entry(junction=True), root_dev=1, volume_of=lambda _p: 1) == "reparse"
    assert entry_disposition(entry(), root_dev=1, volume_of=lambda _p: 2) == "other_volume"
    assert entry_disposition(entry(mode=stat.S_IFDIR), root_dev=1, volume_of=lambda _p: 1) == "dir"
    assert entry_disposition(entry(), root_dev=1, volume_of=lambda _p: 1) == "file"
    assert entry_disposition(entry(error=PermissionError("no")), root_dev=1, volume_of=lambda _p: 1) == "denied"
    assert entry_disposition(entry(error=OSError("io")), root_dev=1, volume_of=lambda _p: 1) == "error"


def test_scan_records_exact_names_hidden_files_and_magic(tmp_path: Path):
    source = _src(tmp_path)
    (source / "MiXeD.TxT").write_text("A", encoding="utf-8")
    (source / ".secret").write_text("hidden", encoding="utf-8")
    (source / "Zdjęcia").mkdir()
    (source / "Zdjęcia" / "Święta ąęł.pdf").write_bytes(b"%PDF-1.4\n")
    (source / "trail").write_text("C", encoding="utf-8")
    (source / "notes.txt").write_bytes(b"\xff\xd8\xff\xe0rest")

    by_name = {rec.name: rec for rec in iter_records(source)}
    assert by_name["MiXeD.TxT"].ext == "txt"
    assert by_name[".secret"].ext == ""
    assert ".secret" in by_name
    polish = by_name["Święta ąęł.pdf"]
    assert polish.rel_path == "Zdjęcia/Święta ąęł.pdf"
    assert polish.path.endswith(os.path.join("Zdjęcia", "Święta ąęł.pdf"))
    assert polish.magic_type == "pdf"
    assert polish.ext_mismatch is False
    assert polish.quick_hash == xxhash.xxh64(b"%PDF-1.4\n").hexdigest()
    assert polish.sha256 is None
    assert "trail" in by_name
    assert by_name["notes.txt"].magic_type == "jpeg"
    assert by_name["notes.txt"].ext_mismatch is True
    assert by_name["notes.txt"].entropy > 0
    root = by_name[source.name]
    assert root.is_dir is True
    assert root.rel_path == ""
    assert root.quick_hash is None
    # ctime on Windows is the creation timestamp, not the inode-change time.
    expected_ctime = "creation" if sys.platform == "win32" else "inode_change"
    assert root.evidence["ctime_meaning"] == expected_ctime


def test_symlinks_are_recorded_and_not_followed(tmp_path: Path):
    source = _src(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("do-not-read", encoding="utf-8")
    real = source / "real"
    real.mkdir()
    (real / "inside.txt").write_text("inside", encoding="utf-8")
    (source / "jump.txt").symlink_to(outside)
    (source / "alias").symlink_to(real, target_is_directory=True)
    (source / "loop").symlink_to(source, target_is_directory=True)

    records = list(iter_records(source))
    rels = {rec.rel_path for rec in records}
    assert "real/inside.txt" in rels
    assert "alias/inside.txt" not in rels
    assert "loop/real/inside.txt" not in rels
    assert all(not rec.path.startswith(str(outside)) for rec in records)

    jump = next(rec for rec in records if rec.name == "jump.txt")
    assert jump.is_reparse_point is True
    assert jump.scan_error == "UNSCANNED_REPARSE_POINT"
    assert jump.quick_hash is None
    assert jump.evidence["link_target"] == str(outside) or jump.evidence["link_target"].endswith("outside.txt")

    alias = next(rec for rec in records if rec.name == "alias")
    assert alias.scan_error == "UNSCANNED_REPARSE_POINT"
    assert alias.is_dir is False


def test_other_volume_is_not_entered(tmp_path: Path):
    source = _src(tmp_path)
    mount = source / "mnt"
    mount.mkdir()
    (mount / "secret.txt").write_text("nope", encoding="utf-8")
    (source / "keep.txt").write_text("yes", encoding="utf-8")

    def volume_of(path: str) -> int:
        return 2 if os.path.basename(path) == "mnt" else 1

    rels = {rec.rel_path for rec in iter_records(source, volume_of=volume_of)}
    assert "keep.txt" in rels
    assert "mnt" in rels
    assert "mnt/secret.txt" not in rels
    mount_rec = next(rec for rec in iter_records(source, volume_of=volume_of) if rec.name == "mnt")
    assert mount_rec.scan_error == "UNSCANNED_UNSUPPORTED"
    assert mount_rec.evidence["reason"] == "other_volume"


def test_unreadable_file_is_an_error_not_a_hash(tmp_path: Path):
    source = _src(tmp_path)
    target = source / "locked.bin"
    target.write_bytes(b"secret-bytes")

    def opener(path: str):
        if path.endswith("locked.bin"):
            raise PermissionError("denied")
        return open_read_only(path)

    rec = next(rec for rec in iter_records(source, open_binary=opener) if rec.name == "locked.bin")
    assert rec.scan_error == "UNSCANNED_ACCESS_DENIED"
    assert rec.quick_hash is None
    assert rec.size == len(b"secret-bytes")


def test_read_error_is_recorded(tmp_path: Path):
    source = _src(tmp_path)
    (source / "bad.bin").write_bytes(b"x")

    def opener(path: str):
        if path.endswith("bad.bin"):
            raise OSError("input/output error")
        return open_read_only(path)

    rec = next(rec for rec in iter_records(source, open_binary=opener) if rec.name == "bad.bin")
    assert rec.scan_error == "UNSCANNED_READ_ERROR"
    assert rec.quick_hash is None


def test_directory_that_cannot_be_listed_does_not_hide_the_failure(tmp_path: Path):
    source = _src(tmp_path)
    secret = source / "secret"
    secret.mkdir()
    (secret / "child.txt").write_text("x", encoding="utf-8")

    def scandir(path: str):
        if os.path.basename(path) == "secret":
            raise PermissionError("denied")
        return os.scandir(path)

    records = list(iter_records(source, scandir=scandir))
    rels = {rec.rel_path for rec in records}
    assert "secret/child.txt" not in rels
    secret_rec = next(rec for rec in records if rec.name == "secret")
    assert secret_rec.scan_error == "UNSCANNED_ACCESS_DENIED"


def test_hard_links_are_both_recorded_with_the_same_file_id(tmp_path: Path):
    source = _src(tmp_path)
    first = source / "a.txt"
    first.write_text("same", encoding="utf-8")
    second = source / "b.txt"
    os.link(first, second)
    records = [rec for rec in iter_records(source) if rec.name in {"a.txt", "b.txt"}]
    assert len(records) == 2
    assert records[0].file_id == records[1].file_id
    assert records[0].hard_links == 2
    assert records[0].quick_hash == records[1].quick_hash


def test_sha256_is_computed_only_when_requested(tmp_path: Path):
    source = _src(tmp_path)
    payload = b"hello-audit"
    (source / "a.txt").write_bytes(payload)
    plain = next(rec for rec in iter_records(source) if rec.name == "a.txt")
    hashed = next(rec for rec in iter_records(source, sha256=True) if rec.name == "a.txt")
    assert plain.sha256 is None
    assert hashed.sha256 == hashlib.sha256(payload).hexdigest()
    assert hashed.quick_hash == xxhash.xxh64(payload).hexdigest()


def test_resume_lists_a_directory_that_was_previously_unreadable(tmp_path: Path):
    source = _src(tmp_path)
    secret = source / "secret"
    secret.mkdir()
    (secret / "child.txt").write_text("x", encoding="utf-8")
    attempts = {"secret": 0}

    def scandir(path: str):
        if os.path.basename(path) == "secret" and attempts["secret"] == 0:
            attempts["secret"] += 1
            raise PermissionError("denied")
        return os.scandir(path)

    first = list(iter_records(source, scandir=scandir))
    denied = next(rec for rec in first if rec.name == "secret")
    assert denied.scan_error == "UNSCANNED_ACCESS_DENIED"
    assert "secret/child.txt" not in {rec.rel_path for rec in first}

    second = list(iter_records(source, skip_paths={rec.path for rec in first}))
    secret_rec = next(rec for rec in second if rec.name == "secret")
    assert secret_rec.scan_error is None
    assert "secret/child.txt" in {rec.rel_path for rec in second}


def test_resume_skip_does_not_open_completed_files(tmp_path: Path):
    source = _src(tmp_path)
    (source / "done.txt").write_text("done", encoding="utf-8")
    (source / "fresh.txt").write_text("fresh", encoding="utf-8")
    first = list(iter_records(source))
    done = next(rec.path for rec in first if rec.name == "done.txt")
    opened: list[str] = []

    def opener(path: str):
        opened.append(path)
        return open_read_only(path)

    second = list(iter_records(source, skip_paths={done}, open_binary=opener))
    assert all(not path.endswith("done.txt") for path in opened)
    assert any(path.endswith("fresh.txt") for path in opened)
    assert "done.txt" not in {rec.name for rec in second}
    assert "fresh.txt" in {rec.name for rec in second}


def test_collector_signals_are_copied_onto_the_record(tmp_path: Path):
    source = _src(tmp_path)
    (source / "a.txt").write_text("a", encoding="utf-8")

    class _Zone(PosixMetadataCollector):
        def enrich(self, path: str, st):
            meta = super().enrich(path, st)
            if st is not None and not meta.is_dir and not meta.is_reparse_point:
                meta.zone_id = 3
                meta.zone_host = "https://example.pl/a"
                meta.zone_referrer = "https://ref.example/a"
                meta.ads_names = ["Zone.Identifier"]
                meta.owner_sid = "S-1-5-21-1000"
            return meta

    rec = next(rec for rec in iter_records(source, collector=_Zone()) if rec.name == "a.txt")
    assert rec.zone_id == 3
    assert rec.zone_host == "https://example.pl/a"
    assert rec.owner_sid == "S-1-5-21-1000"
    assert rec.ads_names == ["Zone.Identifier"]
    assert rec.evidence["zone_referrer"] == "https://ref.example/a"


def test_recycle_bin_i_record_keeps_the_original_path(tmp_path: Path):
    import struct

    source = _src(tmp_path)
    folder = source / "$Recycle.Bin" / "S-1-5-21-1"
    folder.mkdir(parents=True)
    original = r"D:\Users\Jan\Dokumenty\Umowa.pdf"
    payload = struct.pack("<QQQ", 1, 99, 0) + (original + "\x00").encode("utf-16le")
    (folder / "$IABC123.pdf").write_bytes(payload)
    (folder / "$RABC123.pdf").write_bytes(b"%PDF-1.4\n")

    records = list(iter_records(source))
    info = next(rec for rec in records if rec.name == "$IABC123.pdf")
    data = next(rec for rec in records if rec.name == "$RABC123.pdf")
    assert info.scan_error == "RECYCLE_BIN"
    assert info.evidence["recycle_original_path"] == original
    assert info.evidence["recycle_original_size"] == 99
    assert data.scan_error == "RECYCLE_BIN"
    assert data.magic_type == "pdf"


def test_open_read_only_does_not_stamp_atime(tmp_path: Path):
    source = _src(tmp_path)
    target = source / "a.txt"
    target.write_bytes(b"hello")
    mtime_ns = target.stat().st_mtime_ns
    atime_ns = 1_000_000_000_000_000
    os.utime(target, ns=(atime_ns, mtime_ns))

    with open_read_only(str(target)) as handle:
        assert handle.read() == b"hello"

    st = target.stat()
    if sys.platform != "win32":
        # NTFS stamps atime on read on Windows; only mtime is guaranteed there.
        assert st.st_atime_ns == atime_ns
    assert st.st_mtime_ns == mtime_ns


def test_reading_the_tree_does_not_change_it(tmp_path: Path):
    source = _src(tmp_path)
    (source / "Zdjęcia").mkdir()
    (source / "Zdjęcia" / "a.pdf").write_bytes(b"%PDF-1.4\nhello")
    (source / "link.txt").symlink_to(source / "Zdjęcia" / "a.pdf")
    before_content = content_snapshot(source)
    before_meta = metadata_snapshot(source)

    list(iter_records(source, sha256=True))

    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content


def test_reparse_record_survives_readlink_value_error(tmp_path: Path, monkeypatch):
    """Windows raises ValueError for reparse points os.readlink does not understand."""
    source = _src(tmp_path)
    target = source / "cloud.docx"
    target.write_bytes(b"x")

    def boom(_path):
        raise ValueError("not a symbolic link")

    monkeypatch.setattr(os, "readlink", boom)
    with os.scandir(source) as entries:
        entry = next(entries)
    record = _reparse_record(entry, str(target), str(source), PosixMetadataCollector())
    assert record.is_reparse_point is True
    assert "link_target" not in record.evidence
    assert record.scan_error == "UNSCANNED_REPARSE_POINT"


def test_windows_reserved_device_name_file_is_scanned(tmp_path: Path):
    """A `nul` file written on another OS or via \\\\?\\ must not abort the walk."""
    if sys.platform != "win32":
        return
    source = _src(tmp_path)
    target = "\\\\?\\" + str(source) + "\\nul"
    with open(target, "wb") as handle:
        handle.write(b"reserved")
    records = list(iter_records(source))
    rec = next(r for r in records if r.name.casefold() == "nul")
    assert rec.rel_path == "nul"
    assert rec.scan_error is None
    assert rec.size == len(b"reserved")


def test_count_files_matches_the_walk(tmp_path: Path):
    from partition_auditor.scanner import count_files

    source = _src(tmp_path)
    (source / "a.txt").write_text("a", encoding="utf-8")
    (source / "sub").mkdir()
    (source / "sub" / "b.pdf").write_bytes(b"%PDF-1.4\n")
    (source / "link.txt").symlink_to(source / "a.txt")
    walked = [rec for rec in iter_records(source) if not rec.is_dir]
    assert count_files(source) == len(walked) == 3


def test_count_files_honours_the_prune_policy(tmp_path: Path):
    from partition_auditor.scanner import count_files
    from partition_auditor.walk_policy import WalkPolicy

    source = _src(tmp_path)
    (source / "keep.txt").write_text("k", encoding="utf-8")
    skip = source / "node_modules"
    skip.mkdir()
    (skip / "x.js").write_text("1", encoding="utf-8")
    assert count_files(source) == 2
    policy = WalkPolicy(
        meta_only_dir_names=frozenset(),
        prune_dir_names=frozenset({"node_modules"}),
        meta_only_extensions=frozenset(),
    )
    assert count_files(source, policy=policy) == 1
