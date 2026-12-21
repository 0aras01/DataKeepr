"""The list controls of the Files page (items per page, extension, hide reviewed, columns): pure logic run with node."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from partition_auditor.ui import _PAGE

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")

START = "// <list-logic>"
END = "// </list-logic>"


def _run(tmp_path: Path, expression: str):
    block = _PAGE[_PAGE.index(START) : _PAGE.index(END)]
    script = tmp_path / "list.js"
    script.write_text(block + "\nconsole.log(JSON.stringify(" + expression + "));\n", encoding="utf-8")
    done = subprocess.run(["node", str(script)], check=False, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_the_marker_block_is_in_the_page():
    assert _PAGE.count(START) == 1 and _PAGE.count(END) == 1
    assert "document." not in _PAGE[_PAGE.index(START) : _PAGE.index(END)]


def test_page_size_accepts_only_the_offered_numbers(tmp_path: Path):
    assert _run(tmp_path, "[25, 50, 80, 200, 500].map(validPageSize)") == [25, 50, 80, 200, 500]
    junk = "[null, undefined, '50', 51, 0, -1, NaN, [], {}, true, 1e9].map(validPageSize)"
    assert _run(tmp_path, junk) == [80] * 11


def test_the_page_reads_and_saves_the_size_without_dropping_other_prefs():
    assert "PAGE = validPageSize(data.pageSize)" in _PAGE
    assert 'saveUiPref("pageSize", PAGE)' in _PAGE
    assert "Object.assign(uiPrefs(), data)" in _PAGE


def test_extension_choices_start_with_any_and_label_the_counts(tmp_path: Path):
    out = _run(tmp_path, "extensionChoices([{ext: 'pdf', count: 1234}, {ext: 'jpg', count: 7}], '')")
    assert out == [
        {"value": "", "label": "Any"},
        {"value": "pdf", "label": "pdf (1,234)"},
        {"value": "jpg", "label": "jpg (7)"},
    ]


def test_a_chosen_extension_missing_from_the_list_is_kept(tmp_path: Path):
    out = _run(tmp_path, "extensionChoices([{ext: 'pdf', count: 1}], 'xyz')")
    assert out[-1] == {"value": "xyz", "label": "xyz"}
    assert [o["value"] for o in out] == ["", "pdf", "xyz"]
    assert len(_run(tmp_path, "extensionChoices([{ext: 'pdf', count: 1}], 'pdf')")) == 2


def test_extension_choices_survive_a_missing_or_broken_list(tmp_path: Path):
    expression = "[extensionChoices(undefined, ''), extensionChoices([null, {ext: 5}, {ext: ''}, {count: 1}], 'a')]"
    assert _run(tmp_path, expression) == [
        [{"value": "", "label": "Any"}],
        [{"value": "", "label": "Any"}, {"value": "a", "label": "a"}],
    ]


def test_the_extension_filter_is_a_select_that_still_sends_ext():
    assert '<select id="ext">' in _PAGE
    assert 'id="ext" placeholder' not in _PAGE
    assert '["list","verdict","owner","category","pool","path","ext","q"]' in _PAGE
