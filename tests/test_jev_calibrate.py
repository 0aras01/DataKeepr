"""Calibration CLI for folder labels (tools/jev_calibrate.py). No real Jev API."""

from __future__ import annotations

import csv
from pathlib import Path
from types import SimpleNamespace

import pytest

from partition_auditor.db import Database
from partition_auditor.models import make_record
from tools import jev_calibrate as cal


def _rec(rel: str, size: int = 10, *, is_dir: bool = False, mtime: float | None = 100.0, **kw):
    name = rel.rsplit("/", 1)[-1] if rel else ""
    ext = "" if is_dir or not rel or "." not in name else name.rsplit(".", 1)[-1].casefold()
    return make_record(
        path=("D:\\" + rel.replace("/", "\\")) if rel else "D:\\",
        rel_path=rel,
        name=name or "D:",
        ext=ext,
        size=size,
        is_dir=is_dir,
        mtime=mtime,
        **kw,
    )


def _audit(tmp_path: Path, records) -> Path:
    out = tmp_path / "AUDIT"
    db_path = out / "database" / "file_audit.sqlite"
    with Database(db_path) as db:
        db.upsert_files(list(records))
    return out


def _base_tree():
    return [
        _rec("", is_dir=True),
        _rec("Docs", is_dir=True),
        _rec("Docs/a.pdf", 100),
        _rec("Docs/notes.txt", 20),
        _rec("Code", is_dir=True),
        _rec("Code/main.py", 50),
        _rec("Code/readme.md", 10),
        _rec("Pics", is_dir=True),
        _rec("Pics/x.jpg", 200),
        _rec("Empty", is_dir=True),
        _rec("$Recycle.Bin", is_dir=True),
        _rec("$Recycle.Bin/$R1.pdf", 999),
        _rec("System Volume Information", is_dir=True),
        _rec("System Volume Information/IndexerVolumeGuid", 1),
        _rec("App/node_modules", is_dir=True),
        _rec("App/node_modules/pkg/index.js", 30),
        _rec("App", is_dir=True),
        _rec("App/bin/app.exe", 500),
        _rec("OnlyDll", is_dir=True),
        _rec("OnlyDll/x.dll", 40),
    ]


def test_count_folders_reports_planned_extended_and_askable(tmp_path: Path):
    out = _audit(tmp_path, _base_tree())
    report = cal.count_folders(out)
    # Docs (pdf), Pics (jpg) match planned groups; Code matches only with code+text.
    assert report.planned >= 2
    assert report.with_code_text > report.planned
    assert report.askable >= report.with_code_text
    # Empty, root, recycle, SVI, node_modules interior are not askable.
    assert report.askable < 20


def test_count_skips_root_recycle_system_empty_and_meta_only(tmp_path: Path):
    out = _audit(tmp_path, _base_tree())
    report = cal.count_folders(out)
    skipped = set(report.skipped_rel_paths)
    assert "" in skipped or report.askable_rel_paths.count("") == 0
    assert all(not p.startswith("$Recycle.Bin") for p in report.askable_rel_paths)
    assert all(not p.startswith("System Volume Information") for p in report.askable_rel_paths)
    assert "Empty" not in report.askable_rel_paths
    assert all("node_modules" not in p.split("/") for p in report.askable_rel_paths)


def test_write_sample_csv_columns_and_empty_owner(tmp_path: Path):
    records = [_rec("", is_dir=True)]
    for top in ("A", "B", "C"):
        records.append(_rec(top, is_dir=True))
        for i in range(6):
            size = 10 ** (i + 3)  # 1KB .. 100MB-ish
            records.append(_rec(f"{top}/sub{i}", is_dir=True))
            records.append(_rec(f"{top}/sub{i}/f.pdf", size))
    out = _audit(tmp_path, records)
    dest = tmp_path / "labels.csv"
    cal.write_sample(out, dest, n=8)
    rows = list(csv.DictReader(dest.open(encoding="utf-8", newline="")))
    assert len(rows) == 8
    assert set(rows[0]) == {"rel_path", "path", "files_total", "size_total", "top_exts", "owner"}
    assert all(row["owner"] == "" for row in rows)
    tops = {row["rel_path"].split("/", 1)[0] for row in rows}
    assert len(tops) >= 2  # stratified across top-level


def test_score_labels_confusion_latency_and_tokens(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    out = _audit(
        tmp_path,
        [
            _rec("", is_dir=True),
            _rec("Private/a.pdf", 10),
            _rec("Build/out.bin", 20),
            _rec("Mix/doc.pdf", 30),
            _rec("Mix/x.dll", 40),
        ],
    )
    labels = tmp_path / "labels.csv"
    labels.write_text(
        "rel_path,path,files_total,size_total,top_exts,owner\n"
        "Private,D:\\Private,1,10,pdf,private\n"
        "Build,D:\\Build,1,20,bin,reproducible\n"
        "Mix,D:\\Mix,2,70,pdf;dll,mixed\n",
        encoding="utf-8",
    )

    class FakeSdk:
        def __init__(self) -> None:
            self.calls = 0

        def system_one(self, *, state, questions, model=None, timeout=None):
            self.calls += 1
            path = state["path"]
            if path.endswith("Private"):
                role, conf = "user_content", 0.95
            elif path.endswith("Build"):
                role, conf = "reproducible", 0.80
            else:
                role, conf = "mixed", 0.40
            return SimpleNamespace(
                choices={
                    "role": SimpleNamespace(
                        choice=role,
                        confidence=conf,
                        probabilities={role: conf},
                    )
                },
                usage=SimpleNamespace(input_tokens=11, output_tokens=3),
            )

    fake = FakeSdk()
    result = cal.score_labels(out, labels, sdk=fake, model="jev-test")
    assert fake.calls == 3
    assert result.input_tokens == 33
    assert result.output_tokens == 9
    assert result.median_latency_s >= 0.0
    assert result.max_latency_s >= result.median_latency_s
    # high band: private×user_content; mid: reproducible×reproducible; low: mixed×mixed
    assert result.bands["ge_0.90"][("private", "user_content")] == 1
    assert result.bands["0.70_0.90"][("reproducible", "reproducible")] == 1
    assert result.bands["lt_0.70"][("mixed", "mixed")] == 1
    printed = capsys.readouterr().out
    assert "ge_0.90" in printed
    assert "input_tokens" in printed or "tokens" in printed.lower()


def test_score_none_confidence_band(tmp_path: Path):
    out = _audit(tmp_path, [_rec("", is_dir=True), _rec("X/a.pdf", 1)])
    labels = tmp_path / "labels.csv"
    labels.write_text(
        "rel_path,path,files_total,size_total,top_exts,owner\nX,D:\\X,1,1,pdf,private\n",
        encoding="utf-8",
    )

    class FakeSdk:
        def system_one(self, *, state, questions, model=None, timeout=None):
            return SimpleNamespace(
                choices={"role": SimpleNamespace(choice="unknown", confidence=None, probabilities=None)},
                usage=SimpleNamespace(input_tokens=1, output_tokens=1),
            )

    result = cal.score_labels(out, labels, sdk=FakeSdk())
    assert result.bands["none"][("private", "unknown")] == 1


def test_main_count_and_sample_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    out = _audit(tmp_path, _base_tree())
    assert cal.main(["count", "--out", str(out)]) == 0
    text = capsys.readouterr().out
    assert "planned" in text.lower() or "ask" in text.lower()
    dest = tmp_path / "s.csv"
    assert cal.main(["sample", "--out", str(out), "--to", str(dest), "-n", "3"]) == 0
    assert dest.is_file()


def test_main_score_uses_injected_sdk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    out = _audit(tmp_path, [_rec("", is_dir=True), _rec("Y/a.pdf", 1)])
    labels = tmp_path / "labels.csv"
    labels.write_text(
        "rel_path,path,files_total,size_total,top_exts,owner\nY,D:\\Y,1,1,pdf,private\n",
        encoding="utf-8",
    )
    calls = {"n": 0}

    class FakeSdk:
        def system_one(self, *, state, questions, model=None, timeout=None):
            calls["n"] += 1
            return SimpleNamespace(
                choices={"role": SimpleNamespace(choice="user_content", confidence=0.99, probabilities={})},
                usage=SimpleNamespace(input_tokens=2, output_tokens=1),
            )

    monkeypatch.setattr(cal, "_default_sdk", lambda model, api_key=None: FakeSdk())
    assert cal.main(["score", "--out", str(out), "--labels", str(labels)]) == 0
    assert calls["n"] == 1
