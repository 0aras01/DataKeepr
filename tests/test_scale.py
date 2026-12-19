"""Scale, interruption and acceptance checks (FINAL_PLAN.md §16 stage 5 and §17)."""

import json
import os
import signal
import sqlite3
import sys
import time
from pathlib import Path

import pytest

from partition_auditor.classifier import ClassifierConfig
from partition_auditor.cli import main
from partition_auditor.controller import ScanDatabaseError, run_scan
from partition_auditor.db import Database
from tests.fs_snapshot import content_snapshot, metadata_snapshot

CI_SCALE_FILES = 2000


def _paths(db: Database) -> list[str]:
    return [rec.path for rec in db.iter_files()]


def _unique(paths: list[str]) -> bool:
    return len(paths) == len(set(paths))


def _populate(root: Path, count: int) -> None:
    (root / ".hidden").write_text("secret", encoding="utf-8")
    for index in range(count):
        folder = root / f"bucket{index // 100}"
        folder.mkdir(exist_ok=True)
        (folder / f"file{index}.txt").write_text("x", encoding="utf-8")


def test_ctrl_c_mid_scan_resumes_without_duplicates_or_loss(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    _populate(source, 80)
    output = tmp_path / "out"
    seen = {"n": 0}

    def stop(_rec) -> None:
        seen["n"] += 1
        if seen["n"] == 25:
            raise KeyboardInterrupt

    before_meta = metadata_snapshot(source)
    before_content = content_snapshot(source)
    with pytest.raises(KeyboardInterrupt):
        run_scan(source, output, enable_ai=False, on_record=stop)
    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content
    with Database(output / "database" / "file_audit.sqlite") as db:
        partial = _paths(db)
        assert partial
        assert _unique(partial)
        assert db.get_meta("scan_status") == "interrupted"

    run_scan(source, output, enable_ai=False)
    run_scan(source, output, enable_ai=False)
    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content
    with Database(output / "database" / "file_audit.sqlite") as db:
        final = _paths(db)
        names = {Path(path).name for path in final}
        assert _unique(final)
        assert ".hidden" in names
        assert sum(1 for name in names if name.startswith("file")) == 80
        assert db.get_meta("scan_status") == "complete"


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="os.kill(SIGTERM) calls TerminateProcess on Windows and would kill the whole pytest run",
)
def test_sigterm_mid_scan_is_recorded_as_interrupted(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    _populate(source, 30)
    output = tmp_path / "out"
    seen = {"n": 0}

    def stop(_rec) -> None:
        seen["n"] += 1
        if seen["n"] == 8:
            os.kill(os.getpid(), signal.SIGTERM)

    with pytest.raises(KeyboardInterrupt):
        run_scan(source, output, enable_ai=False, on_record=stop)
    with Database(output / "database" / "file_audit.sqlite") as db:
        assert db.get_meta("scan_status") == "interrupted"
        assert _unique(_paths(db))


def test_ctrl_c_mid_classification_resumes_idempotently(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    for index in range(6):
        (source / f"note{index}.txt").write_text("hello", encoding="utf-8")
    output = tmp_path / "out"

    class AnswerClient:
        def complete(self, *, model: str, messages, timeout: float) -> str:
            body = json.loads(messages[-1]["content"])
            if "folders" in body:
                results = [
                    {"path": item["path"], "role": "unknown", "what": "", "unique": []} for item in body["folders"]
                ]
                return json.dumps({"results": results})
            results = []
            for item in body["files"]:
                results.append(
                    {
                        "path": item["path"],
                        "detected_type": "TXT",
                        "language": "en",
                        "category": "document",
                        "summary": "A note.",
                        "contains_personal_data": False,
                        "contains_financial_or_legal_information": False,
                        "contains_unique_user_content": False,
                        "origin_assessment": "unknown",
                        "content_read": "full",
                        "verdict": "REVIEW",
                        "confidence": 0.4,
                        "future_value": 2,
                        "reusability": 2,
                        "reasons": ["Unclear."],
                        "uncertainties": ["Needs a person."],
                    }
                )
            return json.dumps({"results": results})

    class StopClient(AnswerClient):
        # The folder pass runs first; Ctrl+C lands on the first file batch.
        def complete(self, *, model: str, messages, timeout: float) -> str:
            if "files" in json.loads(messages[-1]["content"]):
                raise KeyboardInterrupt
            return super().complete(model=model, messages=messages, timeout=timeout)

    before = content_snapshot(source)
    with pytest.raises(KeyboardInterrupt):
        run_scan(source, output, enable_ai=True, ai_client=StopClient(), ai_config=ClassifierConfig(max_retries=0))
    with Database(output / "database" / "file_audit.sqlite") as db:
        assert db.get_meta("scan_status") == "interrupted"
        assert _unique(_paths(db))
    run_scan(source, output, enable_ai=True, ai_client=AnswerClient(), ai_config=ClassifierConfig(max_retries=0))
    run_scan(source, output, enable_ai=True, ai_client=AnswerClient(), ai_config=ClassifierConfig(max_retries=0))
    assert content_snapshot(source) == before
    with Database(output / "database" / "file_audit.sqlite") as db:
        paths = _paths(db)
        assert _unique(paths)
        notes = [rec for rec in db.iter_files() if rec.name.startswith("note")]
        assert len(notes) == 6
        assert all(rec.list_ in {"1", "2", "3"} for rec in notes)
        assert db.get_meta("scan_status") == "complete"


def test_corrupt_and_locked_databases_and_a_full_disk_leave_the_source_alone(tmp_path: Path, monkeypatch):
    source = tmp_path / "part"
    source.mkdir()
    (source / "a.txt").write_text("a", encoding="utf-8")
    before = content_snapshot(source)
    before_meta = metadata_snapshot(source)

    corrupt_out = tmp_path / "corrupt"
    database = corrupt_out / "database" / "file_audit.sqlite"
    database.parent.mkdir(parents=True)
    database.write_bytes(b"this is not a sqlite database")
    with pytest.raises(ScanDatabaseError):
        run_scan(source, corrupt_out, enable_ai=False)
    assert content_snapshot(source) == before
    assert metadata_snapshot(source) == before_meta

    locked_out = tmp_path / "locked"
    locked_db = locked_out / "database" / "file_audit.sqlite"
    locked_db.parent.mkdir(parents=True)
    holder = sqlite3.connect(locked_db)
    holder.execute("BEGIN EXCLUSIVE")
    with pytest.raises(ScanDatabaseError):
        run_scan(source, locked_out, enable_ai=False)
    holder.close()
    assert content_snapshot(source) == before

    def disk_full(self, recs) -> None:
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(Database, "upsert_files", disk_full)
    with pytest.raises(ScanDatabaseError, match="full"):
        run_scan(source, tmp_path / "full", enable_ai=False)
    assert content_snapshot(source) == before
    assert metadata_snapshot(source) == before_meta


@pytest.mark.skipif(sys.platform == "win32", reason="resource.getrusage (ru_maxrss) is Unix-only")
def test_scale_scan_records_throughput_and_leaves_the_source_unchanged(tmp_path: Path):
    import resource

    count = int(os.environ.get("PARTITION_AUDITOR_SCALE_FILES", CI_SCALE_FILES))
    source = tmp_path / "part"
    source.mkdir()
    _populate(source, count)
    before_meta = metadata_snapshot(source)
    before_content = content_snapshot(source)
    started = time.perf_counter()
    summary = run_scan(source, tmp_path / "out", enable_ai=False)
    elapsed = time.perf_counter() - started
    rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    rate = summary.files / elapsed if elapsed else 0
    print(f"SCALE files={summary.files} seconds={elapsed:.2f} files_per_s={rate:.1f} rss_kb={rss_kb}")
    assert summary.files >= count
    assert elapsed < 180
    assert rate > 20
    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content
    with Database(summary.database) as db:
        assert _unique(_paths(db))
        assert db.get_meta("scan_status") == "complete"


def test_acceptance_source_is_unchanged_and_there_is_no_delete_command(tmp_path: Path, capsys):
    source = tmp_path / "part"
    (source / "Users" / "Jan" / "Documents").mkdir(parents=True)
    (source / "Users" / "Jan" / "Documents" / "umowa.pdf").write_bytes(b"%PDF-1.4\n")
    (source / "Users" / "Jan" / "Documents" / ".secret").write_text("ukryte", encoding="utf-8")
    (source / "Windows" / "System32").mkdir(parents=True)
    (source / "Windows" / "System32" / "kernel32.dll").write_bytes(b"MZ" + b"\x00" * 16)
    (source / "link.txt").symlink_to(source / "Users" / "Jan" / "Documents" / "umowa.pdf")
    before_meta = metadata_snapshot(source)
    before_content = content_snapshot(source)
    summary = run_scan(source, tmp_path / "out", enable_ai=False)
    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content
    with Database(summary.database) as db:
        names = {rec.name: rec for rec in db.iter_files()}
        assert ".secret" in names
        assert names["umowa.pdf"].list_ == "1"
        assert names["kernel32.dll"].list_ == "2"
        assert names["link.txt"].list_ == "3"
        assert all(rec.reasons for rec in db.iter_files() if not rec.is_dir)
    with pytest.raises(SystemExit) as exc:
        main(["delete"])
    assert exc.value.code == 2
    text = (tmp_path / "out" / "delete_candidates_over_90.md").read_text(encoding="utf-8")
    assert "umowa.pdf" not in text
    assert "kernel32.dll" in text
