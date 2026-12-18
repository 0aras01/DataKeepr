"""Scan controller: output placement, resume, and the stage-1 inventory."""

import hashlib
import os
import sys
from pathlib import Path

import pytest
import xxhash

from partition_auditor import __version__
from partition_auditor.cli import main
from partition_auditor.controller import ConsoleLog, ScanControl, ScanDatabaseError, run_scan
from partition_auditor.db import Database
from partition_auditor.ntfs import PosixMetadataCollector
from partition_auditor.scanner import open_read_only
from tests.fs_snapshot import content_snapshot, metadata_snapshot


def _tree(tmp_path: Path) -> tuple[Path, Path]:
    source = tmp_path / "part"
    source.mkdir()
    (source / "Zdjęcia").mkdir()
    (source / "Zdjęcia" / "umowa.pdf").write_bytes(b"%PDF-1.4\n")
    (source / "keep.txt").write_text("keep", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")
    (source / "jump.txt").symlink_to(outside)
    output = tmp_path / "audit"
    return source, output


def test_output_inside_the_source_creates_nothing(tmp_path: Path):
    source, _output = _tree(tmp_path)
    before = content_snapshot(source)
    before_meta = metadata_snapshot(source)
    with pytest.raises(Exception, match="inside"):
        run_scan(source, source / "audit")
    assert content_snapshot(source) == before
    assert metadata_snapshot(source) == before_meta
    assert not (source / "audit").exists()


def test_scan_writes_inventory_only_under_the_output(tmp_path: Path):
    source, output = _tree(tmp_path)
    before = content_snapshot(source)
    before_meta = metadata_snapshot(source)

    summary = run_scan(source, output)

    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before
    assert summary.database.startswith(str(output))
    assert summary.csv_path.startswith(str(output))
    assert summary.markdown_path.startswith(str(output))
    assert Path(summary.database).is_file()
    assert Path(summary.csv_path).is_file()
    assert Path(summary.markdown_path).is_file()
    log = output / "logs" / "scan.log"
    assert log.is_file()
    assert "complete" in log.read_text(encoding="utf-8")

    db = Database(summary.database)
    with db:
        assert db.get_meta("scan_status") == "complete"
        assert db.get_meta("program_version") == __version__
        assert db.get_meta("source_root") == os.path.abspath(source)
        assert summary.files == db.count("is_dir = 0")
        assert summary.directories == db.count("is_dir = 1")
        assert summary.errors == db.count("scan_error IS NOT NULL")
        stored = db.get_file(os.path.join(os.path.abspath(source), "Zdjęcia", "umowa.pdf"))
        assert stored is not None
        assert stored.magic_type == "pdf"
        assert stored.quick_hash == xxhash.xxh64(b"%PDF-1.4\n").hexdigest()
        assert stored.sha256 is None
        assert stored.rel_path == "Zdjęcia/umowa.pdf"

    text = Path(summary.csv_path).read_text(encoding="utf-8-sig")
    markdown = Path(summary.markdown_path).read_text(encoding="utf-8")
    for name in ("umowa.pdf", "keep.txt", "jump.txt", "Zdjęcia"):
        assert name in text
        assert name in markdown
    assert "UNSCANNED_REPARSE_POINT" in text
    assert "UNSCANNED_REPARSE_POINT" in markdown
    assert summary.errors >= 1


def test_sha256_all_stores_the_digest(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    payload = b"hello-audit"
    (source / "a.txt").write_bytes(payload)
    summary = run_scan(source, tmp_path / "audit", sha256_mode="all")
    with Database(summary.database) as db:
        rec = db.get_file(os.path.join(os.path.abspath(source), "a.txt"))
        assert rec is not None
        assert rec.sha256 == hashlib.sha256(payload).hexdigest()


def test_resume_does_not_reread_completed_files_and_finds_new_ones(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    (source / "old.txt").write_text("old", encoding="utf-8")
    output = tmp_path / "audit"
    opened: list[str] = []

    def opener(path: str):
        opened.append(os.path.basename(path))
        return open_read_only(path)

    run_scan(source, output, open_binary=opener)
    opened.clear()
    (source / "new.txt").write_text("new", encoding="utf-8")
    summary = run_scan(source, output, open_binary=opener, resume=True)

    assert "old.txt" not in opened
    assert "new.txt" in opened
    text = Path(summary.csv_path).read_text(encoding="utf-8-sig")
    assert "old.txt" in text
    assert "new.txt" in text


def test_no_resume_rereads_changed_content(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    target = source / "a.txt"
    target.write_bytes(b"before")
    output = tmp_path / "audit"
    run_scan(source, output)
    target.write_bytes(b"after")
    run_scan(source, output, resume=False)
    with Database(output / "database" / "file_audit.sqlite") as db:
        rec = db.get_file(os.path.join(os.path.abspath(source), "a.txt"))
        assert rec is not None
        assert rec.quick_hash == xxhash.xxh64(b"after").hexdigest()


def test_database_refuses_a_different_source(tmp_path: Path):
    first = tmp_path / "one"
    second = tmp_path / "two"
    first.mkdir()
    second.mkdir()
    (first / "a.txt").write_text("a", encoding="utf-8")
    (second / "b.txt").write_text("b", encoding="utf-8")
    output = tmp_path / "audit"
    run_scan(first, output)
    before = content_snapshot(second)
    with pytest.raises(ScanDatabaseError):
        run_scan(second, output)
    assert content_snapshot(second) == before
    with Database(output / "database" / "file_audit.sqlite") as db:
        assert db.get_meta("source_root") == os.path.abspath(first)


def test_an_unexpected_fault_marks_the_scan_interrupted_and_resume_finishes(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    (source / "a.txt").write_text("a", encoding="utf-8")
    (source / "boom.txt").write_text("b", encoding="utf-8")
    output = tmp_path / "audit"

    class Boom(PosixMetadataCollector):
        def enrich(self, path: str, st):
            if os.path.basename(path) == "boom.txt":
                raise RuntimeError("fault")
            return super().enrich(path, st)

    with pytest.raises(RuntimeError, match="fault"):
        run_scan(source, output, collector=Boom())
    with Database(output / "database" / "file_audit.sqlite") as db:
        assert db.get_meta("scan_status") == "interrupted"
    summary = run_scan(source, output)
    assert summary.errors == 0
    text = Path(summary.csv_path).read_text(encoding="utf-8-sig")
    assert "a.txt" in text
    assert "boom.txt" in text
    with Database(summary.database) as db:
        assert db.get_meta("scan_status") == "complete"


def test_cli_scan_prints_phase_progress_on_stderr(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    source, output = _tree(tmp_path)
    assert main(["scan", str(source), "--out", str(output), "--no-ai", "--fast"]) == 0
    captured = capsys.readouterr()
    assert "phase walk" in captured.err
    assert "phase decide" in captured.err
    assert "phase report" in captured.err
    assert "scan complete" in captured.err
    assert "files=" in captured.err
    assert os.path.abspath(source) in captured.err
    assert "files," in captured.out


def test_scan_logs_a_rate_and_the_current_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    source, output = _tree(tmp_path)
    run_scan(source, output, enable_ai=False, mode="fast", log=ConsoleLog(sys.stderr, interval=0))
    err = capsys.readouterr().err
    assert "/s" in err
    assert "keep.txt" in err


def test_scan_counts_the_source_before_the_walk(tmp_path: Path):
    source, output = _tree(tmp_path)
    control = ScanControl()
    run_scan(source, output, enable_ai=False, mode="fast", control=control)
    assert control.files_total == 3  # umowa.pdf, keep.txt and the symlink record
    assert control.snapshot()["files_total"] == 3
    with Database(output / "database" / "file_audit.sqlite") as db:
        assert db.get_meta("files_total") == "3"


def test_stop_pressed_while_counting_stops_before_the_walk(tmp_path: Path):
    source, output = _tree(tmp_path)

    class StopWhileCounting(ScanControl):
        def checkpoint(self, phase, record=None, *, count_error=True):
            if phase == "counting" and self.phase == "counting":
                self.request_stop()  # Stop pressed while count_files is listing directories
            super().checkpoint(phase, record, count_error=count_error)

    with pytest.raises(KeyboardInterrupt):
        run_scan(source, output, enable_ai=False, mode="fast", control=StopWhileCounting())
    with Database(output / "database" / "file_audit.sqlite") as db:
        assert db.get_meta("scan_status") == "interrupted"
        assert db.get_meta("files_total") is None
        assert db.count("is_dir = 0") == 0


def test_console_progress_draws_a_bar_with_a_total(capsys: pytest.CaptureFixture[str]):
    log = ConsoleLog(sys.stderr, interval=0)
    log.total(4)
    log.phase("walk", total=4)
    log.tick(files=2, errors=0)
    err = capsys.readouterr().err
    assert "source files=4" in err
    assert "phase walk files=4" in err
    assert "50%" in err
    assert "2/4 files" in err
    assert "[##########----------]" in err


def test_enrich_progress_includes_an_eta(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    source, output = _tree(tmp_path)
    run_scan(source, output, enable_ai=False, mode="full", log=ConsoleLog(sys.stderr, interval=0))
    err = capsys.readouterr().err
    assert "phase enrich" in err
    assert "eta " in err


def test_cli_scan_and_rejected_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    source, output = _tree(tmp_path)
    assert main(["scan", str(source), "--out", str(output), "--no-ai"]) == 0
    assert (output / "files.csv").is_file()
    code = main(["scan", str(source), "--out", str(source / "out"), "--no-ai"])
    captured = capsys.readouterr()
    assert code == 2
    assert "inside" in captured.err.lower()
    assert not (source / "out").exists()


def test_cli_scan_reports_an_unreachable_model_and_exits_1(tmp_path: Path, capsys, monkeypatch):
    import partition_auditor.classifier as classifier_mod

    monkeypatch.setattr(classifier_mod.time, "sleep", lambda s: None)
    source, output = _tree(tmp_path)
    code = main(["scan", str(source), "--out", str(output), "--base-url", "http://127.0.0.1:9/v1"])
    captured = capsys.readouterr()
    assert code == 1
    assert "AI endpoint error" in captured.err
    assert "after 3 attempts" in captured.err
    assert "--no-ai" in captured.err
    assert not output.exists()


def test_cli_help_lists_commands_and_one_command(capsys: pytest.CaptureFixture[str]):
    assert main(["help"]) == 0
    listed = capsys.readouterr()
    assert listed.err == ""
    assert "scan" in listed.out
    assert "list-models" in listed.out
    assert "ui" in listed.out
    assert "examples:" in listed.out
    assert "partition-auditor scan D:\\ --out E:\\audit" in listed.out
    assert main(["help", "scan"]) == 0
    scan_help = capsys.readouterr()
    assert "--fast" in scan_help.out
    assert "--out" in scan_help.out
    assert "never written" in scan_help.out
    assert "partition-auditor scan D:\\Tree --out E:\\audit --no-ai --fast" in scan_help.out
    assert main(["help", "ui"]) == 0
    ui_help = capsys.readouterr()
    assert "127.0.0.1" in ui_help.out
    assert "partition-auditor ui --out E:\\audit" in ui_help.out
    with pytest.raises(SystemExit) as exc:
        main(["help", "nope"])
    assert exc.value.code == 2


def test_interrupted_scan_logs_status_without_rebuilding_bulk_inventory(tmp_path: Path):
    source, output = _tree(tmp_path)

    def stop(rec) -> None:
        if rec.name == "keep.txt":
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        run_scan(source, output, enable_ai=False, on_record=stop)
    with Database(output / "database" / "file_audit.sqlite") as db:
        assert db.get_meta("scan_status") == "interrupted"
        files = db.count("is_dir = 0")
    assert files >= 1
    log = (output / "logs" / "scan.log").read_text(encoding="utf-8")
    assert "status=interrupted" in log
    assert f"files={files} " in log
    assert not (output / "files.csv").exists()
    assert not (output / "inventory.md").exists()


def test_second_interrupt_during_bookkeeping_still_marks_the_scan_interrupted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from partition_auditor import controller

    source, output = _tree(tmp_path)
    real_status = controller.write_inventory_status
    calls = {"n": 0}

    def interrupt_once(db, out, *, source, status):
        calls["n"] += 1
        if calls["n"] == 1:
            raise KeyboardInterrupt
        return real_status(db, out, source=source, status=status)

    monkeypatch.setattr(controller, "write_inventory_status", interrupt_once)

    def stop(_rec) -> None:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        run_scan(source, output, enable_ai=False, on_record=stop)
    assert calls["n"] == 2
    with Database(output / "database" / "file_audit.sqlite") as db:
        assert db.get_meta("scan_status") == "interrupted"
    assert "status=interrupted" in (output / "logs" / "scan.log").read_text(encoding="utf-8")


def test_cli_scan_interrupted_exits_cleanly(tmp_path: Path, capsys, monkeypatch: pytest.MonkeyPatch):
    from partition_auditor import cli

    def interrupt(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "run_scan", interrupt)
    code = main(["scan", str(tmp_path / "part"), "--out", str(tmp_path / "audit"), "--no-ai"])
    assert code == 130
    err = capsys.readouterr().err
    assert "interrupted" in err
    assert "Traceback" not in err
