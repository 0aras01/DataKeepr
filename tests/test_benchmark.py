"""CLI benchmark: time a scan without writing on the source."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from partition_auditor.benchmark import run_benchmark
from partition_auditor.cli import main
from tests.fs_snapshot import content_snapshot, metadata_snapshot


def test_benchmark_on_a_given_source_only_reads_it(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    source = tmp_path / "part"
    source.mkdir()
    (source / "a.txt").write_text("a", encoding="utf-8")
    before_meta = metadata_snapshot(source)
    before_content = content_snapshot(source)
    output = tmp_path / "bench"

    code = main(["benchmark", "--source", str(source), "--out", str(output), "--fast"])

    assert code == 0
    text = capsys.readouterr().out
    assert "files_per_s:" in text
    assert "phase walk:" in text
    assert "mode: fast" in text
    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content
    assert (output / "database" / "file_audit.sqlite").is_file()
    report = json.loads((output / "benchmark.json").read_text(encoding="utf-8"))
    assert report["files"] >= 1
    assert report["mode"] == "fast"
    assert report["seconds"] >= 0
    assert "walk" in report["phase_timings"]
    assert report["source"] == str(source)


def test_benchmark_refuses_output_inside_the_source(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    source = tmp_path / "part"
    source.mkdir()
    (source / "a.txt").write_text("a", encoding="utf-8")

    code = main(["benchmark", "--source", str(source), "--out", str(source / "out"), "--fast"])

    captured = capsys.readouterr()
    assert code == 2
    assert "inside" in captured.err.lower()
    assert not (source / "out").exists()


def test_benchmark_generated_tree_is_removed(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    output = tmp_path / "bench"

    code = main(["benchmark", "--out", str(output), "--files", "4", "--fast"])

    assert code == 0
    text = capsys.readouterr().out
    assert "files: 4" in text
    report = json.loads((output / "benchmark.json").read_text(encoding="utf-8"))
    assert report["files"] == 4
    assert report["source"] == "generated"
    assert {path.name for path in tmp_path.iterdir()} == {"bench"}


def test_benchmark_rejects_files_when_a_source_is_given(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    source = tmp_path / "part"
    source.mkdir()

    code = main(["benchmark", "--source", str(source), "--out", str(tmp_path / "out"), "--files", "3"])

    captured = capsys.readouterr()
    assert code == 2
    assert "--files" in captured.err
    assert not (tmp_path / "out").exists()


def test_benchmark_help_has_an_example(capsys: pytest.CaptureFixture[str]):
    assert main(["help", "benchmark"]) == 0
    text = capsys.readouterr().out
    assert "only read" in text
    assert "partition-auditor benchmark --out E:\\bench" in text


def test_the_benchmark_reports_peak_memory(tmp_path: Path):
    result = run_benchmark(tmp_path / "bench", files=20)
    assert result["peak_memory_mb"] is None or result["peak_memory_mb"] > 0
    assert "peak_memory_mb" in json.loads((tmp_path / "bench" / "benchmark.json").read_text(encoding="utf-8"))
