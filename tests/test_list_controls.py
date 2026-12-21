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
    assert '["list","verdict","category","pool","path","ext","q"]' in _PAGE


def test_an_explicit_owner_filter_wins_over_hide_reviewed(tmp_path: Path):
    expression = "[effectiveOwner('', true), effectiveOwner('', false), effectiveOwner('keep', true), effectiveOwner('discard', false)]"
    assert _run(tmp_path, expression) == ["none", "", "keep", "discard"]


@pytest.mark.parametrize(
    ("eff", "decision", "expected"),
    [
        ("none", "keep", True), ("none", "discard", True), ("none", None, False),
        ("keep", "keep", False), ("keep", "discard", True), ("keep", None, True),
        ("discard", "discard", False), ("discard", "keep", True), ("", "keep", False), ("", None, False),
    ],
)
def test_a_marked_file_leaves_the_list_by_the_effective_owner_filter(tmp_path: Path, eff: str, decision, expected: bool):
    assert _run(tmp_path, f"leavesList({json.dumps(eff)}, {json.dumps(decision)})") is expected


@pytest.mark.parametrize(
    ("active", "gone", "expected"),
    [
        ("b", ["b"], "c"),
        ("c", ["c", "d"], "b"),
        ("d", ["d"], "c"),
        ("a", ["a", "b", "c", "d"], ""),
        ("b", ["b", "c"], "d"),
        ("zz", ["b"], ""),
        ("b", [], "c"),
    ],
)
def test_the_active_row_moves_to_a_neighbour_that_stays(tmp_path: Path, active: str, gone: list[str], expected: str):
    expression = f"neighbourActive(['a','b','c','d'], {json.dumps(active)}, {json.dumps(gone)})"
    assert _run(tmp_path, expression) == expected


def test_the_hide_choice_is_saved_and_the_folder_tools_ignore_it():
    assert 'saveUiPref("hideReviewed", ev.target.checked)' in _PAGE
    assert "data.hideReviewed" in _PAGE
    assert _PAGE.count("params(true)") == 2
    assert '"decision": null' not in _PAGE  # the Restore button reuses markPaths(paths, null)
    assert "markPaths([file.path], null)" in _PAGE


def test_stored_column_widths_are_validated(tmp_path: Path):
    good = "[40, 64, 300, 110, 150, 120, 56, 80, 400]"
    assert _run(tmp_path, f"validColumns({good})") == [40, 64, 300, 110, 150, 120, 56, 80, 400]
    defaults = _run(tmp_path, "COLUMN_DEFAULTS")
    assert len(defaults) == 9 and min(defaults) >= 40
    junk = [
        "null", "'x'", "{}", "[]", "[1,2,3]", "[40,64,300,110,150,120,56,80]", "[40,64,300,110,150,120,56,80,400,90]",
        "[40,64,300,110,150,120,56,80,39]", "[40,64,300,110,150,120,56,80,'400']", "[40,64,300,110,150,120,56,80,NaN]",
        "[40,64,300,110,150,120,56,80,Infinity]", "[40,64,300,110,150,120,56,80,null]",
    ]
    for value in junk:
        assert _run(tmp_path, f"validColumns({value})") == defaults, value


def test_resizing_never_goes_below_the_minimum_and_reset_restores_the_default(tmp_path: Path):
    assert _run(tmp_path, "resizedColumns(COLUMN_DEFAULTS, 2, 10)")[2] == 40
    assert _run(tmp_path, "resizedColumns(COLUMN_DEFAULTS, 2, 250.6)")[2] == 251
    assert _run(tmp_path, "resizedColumns(COLUMN_DEFAULTS, 2, NaN)")[2] == 40
    assert _run(tmp_path, "resetColumn(resizedColumns(COLUMN_DEFAULTS, 2, 90), 2)") == _run(tmp_path, "COLUMN_DEFAULTS")
    assert _run(tmp_path, "resizedColumns(COLUMN_DEFAULTS, 2, 90).length") == 9


def test_the_table_is_fixed_and_the_columns_are_saved():
    assert 'saveUiPref("columns", columnWidths)' in _PAGE
    assert "table-layout: fixed" in _PAGE
    assert 'id="files-table"' in _PAGE


def test_column_widths_have_an_upper_limit(tmp_path: Path):
    defaults = _run(tmp_path, "COLUMN_DEFAULTS")
    assert _run(tmp_path, "validColumns([40,76,320,110,150,120,56,80,2001])") == defaults
    assert _run(tmp_path, "validColumns([40,76,320,110,150,120,56,80,2000])")[-1] == 2000
    assert _run(tmp_path, "resizedColumns(COLUMN_DEFAULTS, 2, 99999)")[2] == 2000
