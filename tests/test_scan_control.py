"""Pause and stop a scan between committed files. The source is never written."""

import json
import os
import threading
import time
from pathlib import Path

import pytest

from partition_auditor.classifier import ClassifierConfig, LLMUnreachable
from partition_auditor.controller import ScanControl, run_scan
from partition_auditor.db import Database
from partition_auditor.scanner import open_read_only
from tests.fs_snapshot import content_snapshot, metadata_snapshot


def _files(tmp_path: Path) -> tuple[Path, Path]:
    source = tmp_path / "part"
    source.mkdir()
    for name in ("a.txt", "b.txt", "c.txt"):
        (source / name).write_text(name, encoding="utf-8")
    return source, tmp_path / "audit"


def _opener(control: ScanControl, opened: list[str], first: threading.Event):
    def opener(path: str):
        opened.append(os.path.basename(path))
        if len(opened) == 1:
            first.set()
            deadline = time.monotonic() + 10
            while not (control.pause_requested() or control.stop_requested()):
                if time.monotonic() > deadline:
                    raise TimeoutError("scan was not paused or stopped")
                time.sleep(0.01)
        return open_read_only(path)

    return opener


def test_pause_holds_the_scan_and_continue_reads_the_rest_once(tmp_path: Path):
    source, output = _files(tmp_path)
    before_meta = metadata_snapshot(source)
    before_content = content_snapshot(source)
    control = ScanControl()
    opened: list[str] = []
    first = threading.Event()

    def run() -> None:
        run_scan(
            source,
            output,
            enable_ai=False,
            control=control,
            open_binary=_opener(control, opened, first),
        )

    thread = threading.Thread(target=run)
    thread.start()
    assert first.wait(5)
    assert control.request_pause() is True
    assert control.wait_until_blocked(5)
    assert len(opened) == 1
    assert control.snapshot()["files_processed"] == 1
    assert control.snapshot()["phase"] == "inventory"
    assert control.request_continue() is True
    thread.join(10)
    assert not thread.is_alive()
    # The walk opens each file once. Full mode then opens it again to extract text.
    assert sorted(opened) == ["a.txt", "a.txt", "b.txt", "b.txt", "c.txt", "c.txt"]
    with Database(output / "database" / "file_audit.sqlite") as db:
        assert db.get_meta("scan_status") == "complete"
        assert db.count("is_dir = 0") == 3
    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content


def test_stop_while_paused_matches_an_interrupted_scan_and_resume_finishes(tmp_path: Path):
    source, output = _files(tmp_path)
    before_meta = metadata_snapshot(source)
    before_content = content_snapshot(source)
    control = ScanControl()
    opened: list[str] = []
    first = threading.Event()
    outcome: dict[str, str] = {}

    def run() -> None:
        try:
            run_scan(
                source,
                output,
                enable_ai=False,
                control=control,
                open_binary=_opener(control, opened, first),
            )
        except KeyboardInterrupt:
            outcome["status"] = "stopped"
            return
        outcome["status"] = "finished"

    thread = threading.Thread(target=run)
    thread.start()
    assert first.wait(5)
    assert control.request_pause() is True
    assert control.wait_until_blocked(5)
    saved = opened[0]
    assert control.request_stop() is True
    thread.join(10)
    assert outcome["status"] == "stopped"
    assert opened == [saved]
    with Database(output / "database" / "file_audit.sqlite") as db:
        assert db.get_meta("scan_status") == "interrupted"
        assert db.get_file(os.path.join(os.path.abspath(source), saved)) is not None
        assert _unique_paths(db)
    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content

    again: list[str] = []

    def resume_opener(path: str):
        again.append(os.path.basename(path))
        return open_read_only(path)

    run_scan(source, output, enable_ai=False, open_binary=resume_opener)
    # The saved file is skipped by the walk and opened once more for extraction.
    # The other two are opened by the walk and again for extraction.
    assert again.count(saved) == 1
    others = sorted({"a.txt", "b.txt", "c.txt"} - {saved})
    assert sorted(name for name in again if name != saved) == [others[0], others[0], others[1], others[1]]
    with Database(output / "database" / "file_audit.sqlite") as db:
        assert db.get_meta("scan_status") == "complete"
        names = {rec.name for rec in db.iter_files() if not rec.is_dir}
        assert names == {"a.txt", "b.txt", "c.txt"}
        assert _unique_paths(db)
    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content
    log = (output / "logs" / "scan.log").read_text(encoding="utf-8")
    assert "interrupted" in log
    assert "complete" in log


def test_pipeline_phases_follow_the_scan(tmp_path: Path):
    source, output = _files(tmp_path)
    (source / "a.txt").write_text("a", encoding="utf-8")
    quiet = ScanControl()
    run_scan(source, output, enable_ai=False, control=quiet)
    assert quiet.phases == [
        "counting",
        "inventory",
        "content",
        "installation",
        "manual_review",
        "decisions",
        "reports",
    ]

    class Down:
        def complete(self, *, model: str, messages, timeout: float) -> str:
            raise LLMUnreachable("down")

    other = tmp_path / "audit-ai"
    heard = ScanControl()
    with pytest.raises(LLMUnreachable):
        run_scan(
            source,
            other,
            enable_ai=True,
            control=heard,
            ai_client=Down(),
            ai_config=ClassifierConfig(max_retries=0, retry_backoff=0, timeout=1),
        )
    assert heard.phases == [
        "counting",
        "inventory",
        "content",
        "installation",
        "folders",
    ]


def _unique_paths(db: Database) -> bool:
    paths = [rec.path for rec in db.iter_files()]
    return len(paths) == len(set(paths))


def test_classification_shows_the_batch_the_model_is_reading(tmp_path: Path):
    source, output = _files(tmp_path)
    for name in ("a.txt", "b.txt", "c.txt"):
        (source / name).write_text("hello " + name, encoding="utf-8")
    control = ScanControl()
    shown: list = []

    class Watching:
        def complete(self, *, model: str, messages, timeout: float) -> str:
            body = json.loads(messages[-1]["content"])
            if "folders" in body:
                roles = [{"path": item["path"], "role": "unknown", "what": "", "unique": []} for item in body["folders"]]
                return json.dumps({"results": roles})
            shown.append((control.snapshot()["current_path"], [item["path"] for item in body["files"]]))
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        run_scan(source, output, enable_ai=True, control=control, ai_client=Watching(),
                 ai_config=ClassifierConfig(max_retries=0))
    current, batch = shown[0]
    assert len(batch) == 3
    assert current == f"{batch[0]} (+2 more in this batch)"


def test_a_new_phase_drops_the_last_file_path():
    from partition_auditor.models import make_record

    control = ScanControl()
    control.checkpoint("content", make_record(path="D:\\a.txt", rel_path="a.txt", name="a.txt", ext="txt"))
    assert control.snapshot()["current_path"] == "D:\\a.txt"
    # The model phases report counts only, so a path from the walk would look stuck.
    control.checkpoint("classification")
    assert control.snapshot()["current_path"] is None


def test_the_summary_counts_the_model_requests(tmp_path: Path):
    source, output = _files(tmp_path)
    (source / "a.txt").write_text("hello", encoding="utf-8")
    seen = []

    class Client:
        def complete(self, *, model: str, messages, timeout: float) -> str:
            body = json.loads(messages[-1]["content"])
            seen.append("folders" if "folders" in body else "files")
            if "folders" in body:
                roles = [{"path": item["path"], "role": "unknown", "what": "", "unique": []} for item in body["folders"]]
                return json.dumps({"results": roles})
            return json.dumps({"results": []})  # invalid for every file: counted, and the files stay REVIEW

    run_scan(source, output, enable_ai=True, ai_client=Client(), ai_config=ClassifierConfig(max_retries=0))
    summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
    assert summary["model_requests"]["requests"] == len(seen)
    assert summary["model_requests"]["by_phase"]["folders"] == seen.count("folders")
    log = (output / "logs" / "scan.log").read_text(encoding="utf-8")
    assert f"model requests={len(seen)}" in log
