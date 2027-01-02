"""Starting DataKeepr with no arguments opens the page on a default audit folder."""

from __future__ import annotations

from pathlib import Path

import pytest

from partition_auditor import cli
from partition_auditor.safety import OutputInsideSource, assert_output_outside_source


def _default_out(monkeypatch, tmp_path):
    local = tmp_path / "LocalAppData"
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    calls = []
    monkeypatch.setattr(cli, "serve_ui", lambda out, port=None, **kw: calls.append((Path(out), port, kw)))
    assert cli.main([]) == 0
    assert len(calls) == 1
    return calls[0][0]


def test_no_arguments_opens_the_page_on_the_local_audit_folder(monkeypatch, tmp_path):
    out = _default_out(monkeypatch, tmp_path)
    assert out == tmp_path / "LocalAppData" / "DataKeepr" / "audit"


def test_help_still_prints_help_and_does_not_start_the_page(monkeypatch, capsys):
    called = []
    monkeypatch.setattr(cli, "serve_ui", lambda *a, **kw: called.append(1))
    assert cli.main(["help"]) == 0
    assert called == []
    assert "usage: DataKeepr" in capsys.readouterr().out


def test_a_source_that_contains_the_default_folder_is_refused(monkeypatch, tmp_path):
    out = _default_out(monkeypatch, tmp_path)
    out.mkdir(parents=True)
    with pytest.raises(OutputInsideSource):
        assert_output_outside_source(tmp_path / "LocalAppData", out)


def test_the_page_form_shows_the_default_folder(monkeypatch, tmp_path):
    local = tmp_path / "LocalAppData"
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    seen = {}
    monkeypatch.setattr(cli, "serve_ui", lambda out, port=None, **kw: seen.update(out=out, kw=kw))
    assert cli.main([]) == 0
    assert Path(seen["out"]).as_posix().endswith("LocalAppData/DataKeepr/audit")
