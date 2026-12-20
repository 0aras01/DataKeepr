import csv
from pathlib import Path
from types import SimpleNamespace

import pytest

from partition_auditor import copy_keep
from partition_auditor.controller import run_scan
from partition_auditor.db import Database
from partition_auditor.export import ExportJob, ExportRequestError, ExportSettings, plan_export, space_problem
from tests.fs_snapshot import content_snapshot, metadata_snapshot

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


def test_an_export_into_the_source_is_refused(tmp_path: Path):
    source, output = _audit(tmp_path)
    with pytest.raises(ValueError):
        ExportJob().start(output, ExportSettings(select="list1", destination=str(source / "rescue")))
    assert not (source / "rescue").exists()
