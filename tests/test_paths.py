"""One place that finds the rules folder, from source or from the built exe."""

import sys
from pathlib import Path

from partition_auditor import paths


def _clear(monkeypatch):
    monkeypatch.delattr(sys, "frozen", raising=False)
    monkeypatch.delattr(sys, "_MEIPASS", raising=False)


def test_source_checkout_uses_the_repository_rules(monkeypatch):
    _clear(monkeypatch)
    assert paths.rules_dir().name == "rules"
    assert (paths.rules_dir() / "decision_rules.yaml").is_file()


def test_editable_rules_next_to_the_exe_win(monkeypatch, tmp_path):
    _clear(monkeypatch)
    exe = tmp_path / "DataKeepr.exe"
    exe.write_bytes(b"")
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "decision_rules.yaml").write_text("folder_delete_confidence: 0.9\n", encoding="utf-8")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe))
    assert paths.rules_dir() == tmp_path / "rules"


def test_bundled_rules_are_the_fallback_inside_the_exe(monkeypatch, tmp_path):
    _clear(monkeypatch)
    exe = tmp_path / "DataKeepr.exe"
    exe.write_bytes(b"")
    bundle = tmp_path / "_MEI123"
    (bundle / "rules").mkdir(parents=True)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe))
    monkeypatch.setattr(sys, "_MEIPASS", str(bundle), raising=False)
    assert paths.rules_dir() == bundle / "rules"


def test_parents_two_is_left_only_in_paths():
    root = Path(__file__).resolve().parents[1]
    offenders = []
    for folder in ("src/partition_auditor",):
        for source in sorted((root / folder).rglob("*.py")):
            if source.name == "paths.py":
                continue
            if "parents[2]" in source.read_text(encoding="utf-8"):
                offenders.append(source.relative_to(root).as_posix())
    assert offenders == []
