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


class _GateSdk:
    """Answers per folder name so gate violations and summed bands can be checked."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = 0

    def system_one(self, *, state, questions, model=None, timeout=None):
        self.calls += 1
        name = state["path"].rsplit("\\", 1)[-1]
        role, conf = self.answers[name]
        return SimpleNamespace(
            choices={"role": SimpleNamespace(choice=role, confidence=conf, probabilities={})},
            usage=SimpleNamespace(input_tokens=5, output_tokens=2),
        )


def test_score_combines_two_audits_and_finds_gate_violations(tmp_path: Path):
    out_a = _audit(
        tmp_path / "a",
        [_rec("", is_dir=True), _rec("Safe/a.pdf", 1), _rec("Install/b.exe", 2)],
    )
    out_b = _audit(
        tmp_path / "b",
        [_rec("", is_dir=True), _rec("Prywatne/c.pdf", 3), _rec("Temp/d.bin", 4)],
    )
    labels_a = tmp_path / "a.csv"
    labels_a.write_text(
        "rel_path,path,files_total,size_total,top_exts,owner\n"
        "Safe,D:\\Safe,1,1,pdf,private\n"
        "Install,D:\\Install,1,2,exe,reproducible\n",
        encoding="utf-8",
    )
    labels_b = tmp_path / "b.csv"
    labels_b.write_text(
        "rel_path,path,files_total,size_total,top_exts,owner\n"
        "Prywatne,D:\\Prywatne,1,3,pdf,private\n"
        "Temp,D:\\Temp,1,4,bin,mixed\n",
        encoding="utf-8",
    )
    sdk = _GateSdk(
        {
            "Safe": ("user_content", 0.95),
            "Install": ("reproducible", 0.95),
            "Prywatne": ("reproducible", 0.92),  # gate violation
            "Temp": ("reproducible", 0.70),  # below 0.90: not a violation
        }
    )
    report = cal.score_labels([out_a, out_b], [labels_a, labels_b], sdk=sdk)
    assert sdk.calls == 4
    assert report.rows == 4
    assert report.per_audit == [(str(out_a), 2), (str(out_b), 2)]
    assert report.input_tokens == 20 and report.output_tokens == 8
    assert report.bands["ge_0.90"][("private", "user_content")] == 1
    assert report.bands["ge_0.90"][("reproducible", "reproducible")] == 1
    assert report.bands["ge_0.90"][("private", "reproducible")] == 1
    assert report.bands["0.70_0.90"][("mixed", "reproducible")] == 1
    assert len(report.gate_violations) == 1
    assert report.gate_violations[0]["rel_path"] == "Prywatne"
    assert report.gate_violations[0]["audit"] == str(out_b)


def test_score_flags_mismatched_audit_and_label_lists(tmp_path: Path):
    out = _audit(tmp_path, [_rec("", is_dir=True), _rec("X/a.pdf", 1)])
    labels = tmp_path / "labels.csv"
    labels.write_text(
        "rel_path,path,files_total,size_total,top_exts,owner\nX,D:\\X,1,1,pdf,private\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="own --labels"):
        cal.score_labels([out, out], [labels], sdk=_GateSdk({}))


def test_score_prints_gate_verdict(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    out = _audit(tmp_path, [_rec("", is_dir=True), _rec("P/a.pdf", 1)])
    labels = tmp_path / "labels.csv"
    labels.write_text(
        "rel_path,path,files_total,size_total,top_exts,owner\nP,D:\\P,1,1,pdf,private\n",
        encoding="utf-8",
    )
    cal.score_labels(out, labels, sdk=_GateSdk({"P": ("reproducible", 0.95)}))
    text = capsys.readouterr().out
    assert "gate: FAILED" in text
    assert "P (private)" in text
    cal.score_labels(out, labels, sdk=_GateSdk({"P": ("user_content", 0.95)}))
    text = capsys.readouterr().out
    assert "gate: PASSED" in text


def test_main_score_accepts_repeated_out_and_labels(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    out_a = _audit(tmp_path / "a", [_rec("", is_dir=True), _rec("A/a.pdf", 1)])
    out_b = _audit(tmp_path / "b", [_rec("", is_dir=True), _rec("B/b.pdf", 1)])
    labels_a, labels_b = tmp_path / "a.csv", tmp_path / "b.csv"
    labels_a.write_text(
        "rel_path,path,files_total,size_total,top_exts,owner\nA,D:\\A,1,1,pdf,private\n", encoding="utf-8"
    )
    labels_b.write_text(
        "rel_path,path,files_total,size_total,top_exts,owner\nB,D:\\B,1,1,pdf,reproducible\n", encoding="utf-8"
    )
    seen = []

    class FakeSdk:
        def system_one(self, *, state, questions, model=None, timeout=None):
            seen.append(state["path"])
            return SimpleNamespace(
                choices={"role": SimpleNamespace(choice="user_content", confidence=0.99, probabilities={})},
                usage=SimpleNamespace(input_tokens=2, output_tokens=1),
            )

    monkeypatch.setattr(cal, "_default_sdk", lambda model, api_key=None: FakeSdk())
    code = cal.main(
        [
            "score",
            "--out",
            str(out_a),
            "--out",
            str(out_b),
            "--labels",
            str(labels_a),
            "--labels",
            str(labels_b),
        ]
    )
    assert code == 0
    assert seen == ["D:\\A", "D:\\B"]


def test_write_sample_includes_the_scan_root(tmp_path: Path):
    records = [
        _rec("", is_dir=True),
        _rec("FB_IMG_1720601358517.jpg", 129333),
        _rec("AnyDesk.exe", 5371208),
        _rec("Docs", is_dir=True),
        _rec("Docs/a.pdf", 100),
        _rec("Pics", is_dir=True),
        _rec("Pics/x.jpg", 200),
    ]
    out = _audit(tmp_path, records)
    dest = tmp_path / "labels.csv"
    cal.write_sample(out, dest, n=3)
    rows = list(csv.DictReader(dest.open(encoding="utf-8", newline="")))
    assert len(rows) == 3
    root_rows = [row for row in rows if row["rel_path"] == ""]
    assert len(root_rows) == 1
    assert root_rows[0]["path"].startswith("D:")
    assert int(root_rows[0]["files_total"]) == 4  # the two loose files plus Docs and Pics
    assert int(root_rows[0]["size_total"]) == 129333 + 5371208 + 100 + 200
    names = root_rows[0]["top_exts"].split(";")
    assert "jpg" in names and "exe" in names


def test_write_sample_includes_the_root_even_when_n_is_one(tmp_path: Path):
    out = _audit(tmp_path, [_rec("", is_dir=True), _rec("Docs/a.pdf", 1), _rec("loose.txt", 5)])
    dest = tmp_path / "labels.csv"
    cal.write_sample(out, dest, n=1)
    rows = list(csv.DictReader(dest.open(encoding="utf-8", newline="")))
    assert [row["rel_path"] for row in rows] == [""]


def test_count_does_not_add_the_root_to_askable(tmp_path: Path):
    out = _audit(tmp_path, _base_tree())
    report = cal.count_folders(out)
    assert "" not in report.askable_rel_paths


def test_score_parallel_requests_run_concurrently(tmp_path: Path):
    import threading
    import time as _time

    records = [_rec("", is_dir=True)]
    for i in range(6):
        records.append(_rec(f"F{i}/a.pdf", 1))
    out = _audit(tmp_path, records)
    labels = tmp_path / "labels.csv"
    labels.write_text(
        "rel_path,path,files_total,size_total,top_exts,owner\n"
        + "".join(f"F{i},D:\\F{i},1,1,pdf,private\n" for i in range(6)),
        encoding="utf-8",
    )
    lock = threading.Lock()
    active = {"now": 0, "max": 0}

    class SlowSdk:
        def system_one(self, *, state, questions, model=None, timeout=None):
            with lock:
                active["now"] += 1
                active["max"] = max(active["max"], active["now"])
            _time.sleep(0.05)
            with lock:
                active["now"] -= 1
            return SimpleNamespace(
                choices={"role": SimpleNamespace(choice="user_content", confidence=0.95, probabilities={})},
                usage=SimpleNamespace(input_tokens=2, output_tokens=1),
            )

    report = cal.score_labels(out, labels, sdk=SlowSdk(), parallel_requests=3)
    assert active["max"] >= 2
    assert report.rows == 6
    assert report.bands["ge_0.90"][("private", "user_content")] == 6


def test_main_score_passes_parallel_requests(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    out = _audit(tmp_path, [_rec("", is_dir=True), _rec("X/a.pdf", 1)])
    labels = tmp_path / "labels.csv"
    labels.write_text(
        "rel_path,path,files_total,size_total,top_exts,owner\nX,D:\\X,1,1,pdf,private\n",
        encoding="utf-8",
    )
    seen = {}

    class FakeSdk:
        def system_one(self, *, state, questions, model=None, timeout=None):
            return SimpleNamespace(
                choices={"role": SimpleNamespace(choice="user_content", confidence=0.99, probabilities={})},
                usage=SimpleNamespace(input_tokens=2, output_tokens=1),
            )

    monkeypatch.setattr(cal, "_default_sdk", lambda model, api_key=None: FakeSdk())
    real = cal.score_labels
    monkeypatch.setattr(
        cal,
        "score_labels",
        lambda *a, **kw: (seen.update(kw), real(*a, **kw))[1],
    )
    assert cal.main(["score", "--out", str(out), "--labels", str(labels), "--parallel-requests", "4"]) == 0
    assert seen["parallel_requests"] == 4
