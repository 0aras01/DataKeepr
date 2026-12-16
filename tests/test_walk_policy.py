"""Walk policy: early path skips and deferred content opens."""

from __future__ import annotations

import os
from pathlib import Path

import xxhash

from partition_auditor.scanner import iter_records
from partition_auditor.walk_policy import (
    WalkPolicy,
    default_walk_policy,
    needs_content_open,
    should_prune_dir,
)


def _src(tmp_path: Path) -> Path:
    source = tmp_path / "part"
    source.mkdir()
    return source


def test_default_policy_marks_winsxs_and_node_modules_meta_only():
    policy = default_walk_policy()
    assert needs_content_open("Windows/WinSxS/x.dll", "x.dll", "dll", policy) is False
    assert needs_content_open("app/node_modules/pkg/index.js", "index.js", "js", policy) is False
    assert needs_content_open("Docs/report.pdf", "report.pdf", "pdf", policy) is True
    assert needs_content_open("bin/tool.exe", "tool.exe", "exe", policy) is False
    assert should_prune_dir("WinSxS", policy) is False  # listed, not pruned by default


def test_meta_only_walk_skips_file_open(tmp_path: Path):
    source = _src(tmp_path)
    target = source / "Docs"
    target.mkdir()
    pdf = target / "a.pdf"
    pdf.write_bytes(b"%PDF-1.4\nhello")

    opened: list[str] = []

    def opener(path: str):
        opened.append(path)
        return open(path, "rb")

    records = list(iter_records(source, open_binary=opener, read_content=False))
    files = [rec for rec in records if not rec.is_dir]
    assert len(files) == 1
    assert files[0].quick_hash is None
    assert files[0].magic_type is None
    assert opened == []


def test_policy_skips_open_under_node_modules_even_when_read_content(tmp_path: Path):
    source = _src(tmp_path)
    nm = source / "app" / "node_modules" / "left-pad"
    nm.mkdir(parents=True)
    (nm / "index.js").write_text("module.exports=1", encoding="utf-8")
    (source / "readme.md").write_text("# hi", encoding="utf-8")

    opened: list[str] = []

    def opener(path: str):
        opened.append(os.path.basename(path))
        return open(path, "rb")

    by_name = {rec.name: rec for rec in iter_records(source, open_binary=opener, read_content=True)}
    assert "index.js" not in opened
    assert "readme.md" in opened
    assert by_name["index.js"].quick_hash is None
    assert by_name["index.js"].evidence.get("content_deferred") is True
    assert by_name["readme.md"].quick_hash == xxhash.xxh64(b"# hi").hexdigest()


def test_prune_dir_does_not_list_children(tmp_path: Path):
    source = _src(tmp_path)
    huge = source / "WinSxS"
    huge.mkdir()
    (huge / "manifest.dat").write_bytes(b"x" * 100)
    (source / "keep.txt").write_text("k", encoding="utf-8")

    policy = WalkPolicy(
        meta_only_dir_names=frozenset(),
        prune_dir_names=frozenset({"winsxs"}),
        meta_only_extensions=frozenset(),
    )
    names = {rec.name for rec in iter_records(source, policy=policy)}
    assert "WinSxS" in names
    assert "manifest.dat" not in names
    assert "keep.txt" in names
    winsxs = next(rec for rec in iter_records(source, policy=policy) if rec.name == "WinSxS")
    assert winsxs.is_dir is True
    assert winsxs.evidence.get("walk_pruned") is True


def test_recycle_i_still_opened_under_policy(tmp_path: Path):
    source = _src(tmp_path)
    bin_dir = source / "$Recycle.Bin" / "S-1-5"
    bin_dir.mkdir(parents=True)
    # Minimal $I is optional; we only assert the open happens for $I* names.
    (bin_dir / "$Iabc").write_bytes(b"\x00" * 24)
    (bin_dir / "$Rabc").write_bytes(b"payload")

    opened: list[str] = []

    def opener(path: str):
        opened.append(os.path.basename(path))
        return open(path, "rb")

    list(iter_records(source, open_binary=opener, read_content=True))
    assert "$Iabc" in opened
