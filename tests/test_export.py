import csv
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from partition_auditor import copy_keep
from partition_auditor.cli import main
from partition_auditor.content import _sevenzip_exe, parse_7z_listing
from partition_auditor.controller import run_scan
from partition_auditor.db import Database
from partition_auditor.export import ExportJob, ExportRequestError, ExportSettings, plan_export, space_problem
from partition_auditor.export_7z import MANIFEST_NAME
from tests.fs_snapshot import content_snapshot, metadata_snapshot
from tests.test_export_7z import needs_7z

LISTS = {
    "umowa.txt": ("1", "KEEP"),
    "zdjecie.jpg": ("1", "REVIEW"),
    "cache.tmp": ("2", "DELETE"),
    "faktura.pdf": ("1", "KEEP"),
}


def _audit(tmp_path: Path) -> tuple[Path, Path]:
    source = tmp_path / "part"
    (source / "Users" / "Jan").mkdir(parents=True)
    for name in LISTS:
        (source / "Users" / "Jan" / name).write_bytes(name.encode())
    output = tmp_path / "audit"
    run_scan(source, output, enable_ai=False)
    with Database(output / "database" / "file_audit.sqlite") as db:
        for rec in db.iter_files():
            if not rec.is_dir:
                rec.list_, rec.verdict = LISTS[rec.name]
                db.upsert_file(rec)
    return source, output


def _names(plan) -> list[str]:
    return sorted(Path(item.rel_path).name for item in plan.files)


def _mark(output: Path, folder: Path, name: str, decision: str) -> None:
    with Database(output / "database" / "file_audit.sqlite") as db:
        db.set_owner_decisions([str((folder / name).resolve())], decision)


def test_the_selections_pick_the_right_files(tmp_path: Path):
    source, output = _audit(tmp_path)
    assert _names(plan_export(output, "list1")) == ["faktura.pdf", "umowa.txt", "zdjecie.jpg"]
    assert _names(plan_export(output, "keep")) == ["faktura.pdf", "umowa.txt"]
    picked = plan_export(output, "paths", paths=[str((source / "Users" / "Jan" / "cache.tmp").resolve()), "D:\\x.txt"])
    assert _names(picked) == ["cache.tmp"]
    assert plan_export(output, "list1").total_bytes == sum(len(n) for n in ("faktura.pdf", "umowa.txt", "zdjecie.jpg"))


def test_there_is_no_default_selection_and_an_unknown_one_is_refused(tmp_path: Path):
    _source, output = _audit(tmp_path)
    with pytest.raises(TypeError):
        plan_export(output)  # type: ignore[call-arg]
    with pytest.raises(ValueError):
        plan_export(output, "everything")
    with pytest.raises(ValueError, match="no scan database"):
        plan_export(tmp_path / "nothing", "list1")
    assert not (tmp_path / "nothing").exists()


def test_list_1_skips_not_needed_and_adds_keep_marks(tmp_path: Path):
    source, output = _audit(tmp_path)
    folder = source / "Users" / "Jan"
    _mark(output, folder, "zdjecie.jpg", "discard")
    _mark(output, folder, "cache.tmp", "keep")
    assert _names(plan_export(output, "list1")) == ["cache.tmp", "faktura.pdf", "umowa.txt"]
    assert _names(plan_export(output, "keep")) == ["cache.tmp", "faktura.pdf", "umowa.txt"]


def test_an_export_without_room_is_refused_before_it_starts(tmp_path: Path, monkeypatch):
    _source, output = _audit(tmp_path)
    plan = plan_export(output, "list1")
    full = SimpleNamespace(total=100, used=90, free=10)
    monkeypatch.setattr("partition_auditor.export.shutil.disk_usage", lambda path: full)
    problem = space_problem(tmp_path / "new" / "rescue", plan, archive=True)
    assert problem is not None and "free" in problem
    empty = SimpleNamespace(total=2**40, used=0, free=2**40)
    monkeypatch.setattr("partition_auditor.export.shutil.disk_usage", lambda path: empty)
    assert space_problem(tmp_path / "new" / "rescue", plan, archive=True) is None


def test_a_missing_or_unknown_selection_is_refused_by_the_job(tmp_path: Path):
    _source, output = _audit(tmp_path)
    with pytest.raises(ExportRequestError, match="select must be list1, keep or paths"):
        ExportJob().start(output, ExportSettings(destination=str(tmp_path / "rescue")))
    with pytest.raises(ExportRequestError, match="select must be list1, keep or paths"):
        ExportJob().start(output, ExportSettings(select="all", destination=str(tmp_path / "rescue")))


def test_a_folder_export_runs_in_the_background_and_leaves_the_source_alone(tmp_path: Path):
    source, output = _audit(tmp_path)
    before = (metadata_snapshot(source), content_snapshot(source))
    job = ExportJob()
    job.start(output, ExportSettings(select="list1", format="folder", destination=str(tmp_path / "rescue")))
    status = job.wait(timeout=30)
    assert (status["state"], status["copied"], status["failed"]) == ("finished", 3, 0)
    assert (tmp_path / "rescue" / "Users" / "Jan" / "umowa.txt").read_bytes() == b"umowa.txt"
    with (tmp_path / "rescue" / "_partition_auditor_export.csv").open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert sorted(row["rel_path"] for row in rows) == [
        "Users/Jan/faktura.pdf",
        "Users/Jan/umowa.txt",
        "Users/Jan/zdjecie.jpg",
    ]
    assert {row["status"] for row in rows} == {"copied"}
    assert (metadata_snapshot(source), content_snapshot(source)) == before


def test_a_stopped_folder_export_keeps_its_log_and_a_rerun_skips_what_is_done(tmp_path: Path, monkeypatch):
    _source, output = _audit(tmp_path)
    job = ExportJob()
    real = copy_keep._copy_one

    def first_then_stop(database, destination, path):
        result = real(database, destination, path)
        job.stop()
        return result

    monkeypatch.setattr("partition_auditor.export._copy_one", first_then_stop)
    settings = ExportSettings(select="list1", format="folder", destination=str(tmp_path / "rescue"))
    job.start(output, settings)
    status = job.wait(timeout=30)
    assert (status["state"], status["copied"]) == ("stopped", 1)
    with (output / "copy_log.csv").open(encoding="utf-8") as handle:
        assert len(list(csv.DictReader(handle))) == 1
    monkeypatch.setattr("partition_auditor.export._copy_one", real)
    job.start(output, settings)
    status = job.wait(timeout=30)
    assert (status["state"], status["skipped"], status["copied"]) == ("finished", 1, 2)


def test_an_export_with_nothing_to_copy_is_refused(tmp_path: Path):
    _source, output = _audit(tmp_path)
    settings = ExportSettings(select="paths", paths=["D:\\not-in-the-audit.txt"], destination=str(tmp_path / "rescue"))
    with pytest.raises(ExportRequestError, match="nothing to export"):
        ExportJob().start(output, settings)
    assert not (tmp_path / "rescue").exists()


def test_an_export_into_the_source_is_refused(tmp_path: Path):
    source, output = _audit(tmp_path)
    with pytest.raises(ValueError):
        ExportJob().start(output, ExportSettings(select="list1", destination=str(source / "rescue")))
    assert not (source / "rescue").exists()


@needs_7z
def test_a_7z_export_is_verified_and_leaves_the_source_alone(tmp_path: Path):
    source, output = _audit(tmp_path)
    before = (metadata_snapshot(source), content_snapshot(source))
    job = ExportJob()
    job.start(output, ExportSettings(select="list1", format="7z", destination=str(tmp_path / "rescue")))
    status = job.wait(timeout=120)
    assert (status["state"], status["failed"], status["copied"]) == ("finished", 0, 3)
    assert (status["files_done"], status["bytes_done"]) == (status["files_total"], status["bytes_total"])
    archive = Path(status["archive"])
    assert archive.parent == tmp_path / "rescue" and archive.suffix == ".7z"
    listed = subprocess.run(
        [_sevenzip_exe(), "l", "-slt", "-ba", "-sccUTF-8", str(archive)], capture_output=True, check=True
    ).stdout.decode("utf-8")
    paths = {path for path, _size, _crc in parse_7z_listing(listed)}
    assert paths == {"Users/Jan/faktura.pdf", "Users/Jan/umowa.txt", "Users/Jan/zdjecie.jpg", MANIFEST_NAME}
    with (tmp_path / "rescue" / (archive.stem + ".csv")).open(encoding="utf-8") as handle:
        assert {row["status"] for row in csv.DictReader(handle)} == {"archived"}
    assert sorted(p.name for p in (tmp_path / "rescue").iterdir()) == [archive.name, archive.stem + ".csv"]
    assert (metadata_snapshot(source), content_snapshot(source)) == before


@needs_7z
def test_a_7z_export_takes_paths_longer_than_260_characters(tmp_path: Path):
    from partition_auditor.scanner import extended_path

    source = tmp_path / "part"
    deep = source / "Zdjęcia" / ("ą" * 60) / ("ł" * 60) / ("ę" * 60) / ("ś" * 60)
    os.makedirs(extended_path(str(deep)))
    with open(extended_path(str(deep / "umowa ąę.txt")), "wb") as handle:
        handle.write(b"umowa")
    output = tmp_path / "audit"
    run_scan(source, output, enable_ai=False)
    with Database(output / "database" / "file_audit.sqlite") as db:
        for rec in db.iter_files():
            if not rec.is_dir:
                rec.list_ = "1"
                db.upsert_file(rec)
    job = ExportJob()
    job.start(output, ExportSettings(select="list1", format="7z", destination=str(tmp_path / "rescue")))
    status = job.wait(timeout=120)
    assert (status["state"], status["failed"], status["copied"]) == ("finished", 0, 1)


def test_a_stopped_7z_export_removes_its_partial_archive(tmp_path: Path, monkeypatch):
    _source, output = _audit(tmp_path)
    job = ExportJob()

    def stalled(command, cwd, on_progress, stop):
        Path(command[-2]).write_bytes(b"7z partial")
        stop.wait(10)
        return 255, "stopped"

    monkeypatch.setattr("partition_auditor.export.run_archive", stalled)
    monkeypatch.setattr("partition_auditor.export._sevenzip_exe", lambda: "7z.exe")
    monkeypatch.setattr("partition_auditor.export.knows_keep_access_time", lambda exe, work: False)
    job.start(output, ExportSettings(select="list1", format="7z", destination=str(tmp_path / "rescue")))
    job.stop()
    status = job.wait(timeout=30)
    assert status["state"] == "stopped"
    assert list((tmp_path / "rescue").glob("partition-audit-*.7z*")) == []
    assert [p.name for p in (tmp_path / "rescue").iterdir()] == []


def test_a_failed_7z_run_leaves_no_archive_that_looks_like_a_backup(tmp_path: Path, monkeypatch):
    _source, output = _audit(tmp_path)

    def broken(command, cwd, on_progress, stop):
        Path(command[-2]).write_bytes(b"7z partial")
        return 2, "fatal error"

    monkeypatch.setattr("partition_auditor.export.run_archive", broken)
    monkeypatch.setattr("partition_auditor.export._sevenzip_exe", lambda: "7z.exe")
    monkeypatch.setattr("partition_auditor.export.knows_keep_access_time", lambda exe, work: False)
    job = ExportJob()
    job.start(output, ExportSettings(select="list1", format="7z", destination=str(tmp_path / "rescue")))
    status = job.wait(timeout=30)
    assert status["state"] == "failed" and "exit code 2" in status["error"]
    assert [p.name for p in (tmp_path / "rescue").iterdir()] == []


@needs_7z
def test_a_split_7z_export_names_its_first_volume(tmp_path: Path):
    _source, output = _audit(tmp_path)
    job = ExportJob()
    settings = ExportSettings(select="list1", format="7z", destination=str(tmp_path / "rescue"), volume_size="1k")
    job.start(output, settings)
    status = job.wait(timeout=120)
    assert (status["state"], status["failed"]) == ("finished", 0)
    assert status["archive"].endswith(".7z.001") and Path(status["archive"]).is_file()


def test_a_7z_export_with_a_bad_option_or_an_existing_archive_is_refused(tmp_path: Path, monkeypatch):
    _source, output = _audit(tmp_path)
    monkeypatch.setattr("partition_auditor.export._sevenzip_exe", lambda: "7z.exe")
    rescue = tmp_path / "rescue"
    for bad in ({"volume_size": "4g -sdel"}, {"level": "ultra"}):
        with pytest.raises(ExportRequestError):
            ExportJob().start(output, ExportSettings(select="list1", format="7z", destination=str(rescue), **bad))

    class Clock:
        @staticmethod
        def now():
            from datetime import datetime

            return datetime(2026, 12, 20, 11, 30, 0)

    monkeypatch.setattr("partition_auditor.export.datetime", Clock)
    rescue.mkdir()
    (rescue / "partition-audit-20261220-113000.7z.001").write_bytes(b"old")
    with pytest.raises(ExportRequestError, match="already exists"):
        ExportJob().start(output, ExportSettings(select="list1", format="7z", destination=str(rescue)))
    assert [p.name for p in rescue.iterdir()] == ["partition-audit-20261220-113000.7z.001"]


def test_export_from_the_command_line(tmp_path: Path, capsys):
    source, output = _audit(tmp_path)
    assert main(["export", "--out", str(output), "--to", str(tmp_path / "rescue"), "--select", "list1"]) == 0
    assert "copied 3, skipped 0, failed 0" in capsys.readouterr().out
    assert main(["export", "--out", str(output), "--to", str(source / "inside"), "--select", "list1"]) == 2
    assert "inside" in capsys.readouterr().err
    assert main(["export", "--out", str(tmp_path / "nothing"), "--to", str(tmp_path / "r2"), "--select", "keep"]) == 2
    assert "no scan database" in capsys.readouterr().err


def test_the_export_command_needs_a_selection(tmp_path: Path, capsys):
    _source, output = _audit(tmp_path)
    with pytest.raises(SystemExit) as stop:
        main(["export", "--out", str(output), "--to", str(tmp_path / "rescue")])
    assert stop.value.code == 2
    assert "--select" in capsys.readouterr().err
    assert not (tmp_path / "rescue").exists()


@needs_7z
def test_export_to_a_7z_archive_from_the_command_line(tmp_path: Path, capsys):
    _source, output = _audit(tmp_path)
    assert main(["export", "--out", str(output), "--to", str(tmp_path / "rescue"), "--select", "keep", "--format", "7z"]) == 0
    assert "archived 2, changed 0, failed 0:" in capsys.readouterr().out
    assert main(["export", "--out", str(output), "--to", str(tmp_path / "r2"), "--select", "keep", "--format", "7z", "--volume-size", "x"]) == 2
    assert "volume size" in capsys.readouterr().err
