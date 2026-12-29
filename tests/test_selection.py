"""The selection logic of the Files page: pure functions in the page script, run with node."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from partition_auditor.ui import _PAGE

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")

START = "// <selection-logic>"
END = "// </selection-logic>"


def _run(tmp_path: Path, expression: str):
    block = _PAGE[_PAGE.index(START) : _PAGE.index(END)]
    script = tmp_path / "selection.js"
    script.write_text(block + "\nconsole.log(JSON.stringify(" + expression + "));\n", encoding="utf-8")
    done = subprocess.run(["node", str(script)], check=False, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_the_marker_block_is_in_the_page():
    assert _PAGE.count(START) == 1 and _PAGE.count(END) == 1
    assert "document." not in _PAGE[_PAGE.index(START) : _PAGE.index(END)]


@pytest.mark.parametrize(
    ("key", "mods", "expected"),
    [
        ("ArrowDown", {}, "down"),
        ("j", {}, "down"),
        ("ArrowUp", {}, "up"),
        ("ArrowDown", {"shift": True}, "extendDown"),
        ("ArrowUp", {"shift": True}, "extendUp"),
        (" ", {}, "toggle"),
        ("Enter", {}, "open"),
        ("a", {"ctrl": True}, "selectAll"),
        ("k", {}, "mark"),
        ("n", {}, "mark"),
        ("u", {}, "mark"),
        ("k", {"ctrl": True}, None),
        ("k", {"alt": True}, None),
        ("x", {}, None),
    ],
)
def test_key_actions(tmp_path: Path, key: str, mods: dict, expected):
    assert _run(tmp_path, f"keyAction({json.dumps(key)}, {json.dumps(mods)})") == expected


def test_mark_keys_map_to_decisions(tmp_path: Path):
    assert _run(tmp_path, "MARK_KEYS") == {"k": "keep", "n": "discard", "u": None}


def test_stepping_stays_on_the_page(tmp_path: Path):
    assert _run(tmp_path, "[stepIndex(-1, 1, 5), stepIndex(-1, -1, 5), stepIndex(0, -1, 5), stepIndex(4, 1, 5), stepIndex(2, 1, 5), stepIndex(0, 1, 0)]") == [0, 0, 0, 4, 3, -1]


def test_a_range_runs_from_the_anchor_in_either_direction(tmp_path: Path):
    page = '["a","b","c","d","e"]'
    assert _run(tmp_path, f"rangePaths({page}, 'b', 'd')") == ["b", "c", "d"]
    assert _run(tmp_path, f"rangePaths({page}, 'd', 'b')") == ["b", "c", "d"]
    assert _run(tmp_path, f"rangePaths({page}, 'zz', 'c')") == ["c"]
    assert _run(tmp_path, f"rangePaths({page}, 'a', 'zz')") == []


def test_range_selection_replaces_the_page_and_keeps_other_pages(tmp_path: Path):
    page = '["a","b","c","d"]'
    # "x" is on another page, "a" was picked by hand on this one: the range replaces it.
    assert _run(tmp_path, f"Array.from(rangeSelection(['x','a'], {page}, 'b', 'c')).sort()") == ["b", "c", "x"]
    # Shift+Down then Shift+Up shrinks the range again.
    assert _run(tmp_path, f"Array.from(rangeSelection(['b','c','d'], {page}, 'b', 'b')).sort()") == ["b"]


def test_toggle_and_page_toggle(tmp_path: Path):
    assert _run(tmp_path, "Array.from(toggled(['a'], 'b')).sort()") == ["a", "b"]
    assert _run(tmp_path, "Array.from(toggled(['a','b'], 'a'))") == ["b"]
    assert _run(tmp_path, "Array.from(pageToggle(['x'], ['a','b'], true)).sort()") == ["a", "b", "x"]
    assert _run(tmp_path, "Array.from(pageToggle(['x','a'], ['a','b'], false))") == ["x"]


def test_page_selection_state(tmp_path: Path):
    expr = "[pageSelectionState([], ['a','b']), pageSelectionState(['a','x'], ['a','b']), pageSelectionState(['b','a'], ['a','b']), pageSelectionState([], [])]"
    assert _run(tmp_path, expr) == ["none", "some", "all", "none"]


def test_marks_go_to_the_selection_or_else_the_active_row(tmp_path: Path):
    assert _run(tmp_path, "markTargets(['a','b'], 'c')") == ["a", "b"]
    assert _run(tmp_path, "markTargets([], 'c')") == ["c"]
    assert _run(tmp_path, "markTargets([], '')") == []


def test_select_all_filtered_is_offered_only_for_a_full_page_of_a_larger_list(tmp_path: Path):
    expr = "[offerSelectFiltered('all', 891, 80), offerSelectFiltered('all', 80, 80), offerSelectFiltered('some', 891, 40), offerSelectFiltered('all', 891, 25)]"
    assert _run(tmp_path, expr) == [True, False, False, True]


def test_held_mark_keys_and_the_folder_view_are_ignored(tmp_path: Path):
    expr = ("[keyAction('n', {repeat: true}), keyAction('k', {repeat: true}), keyAction('ArrowDown', {repeat: true}), "
            "keyAction('n', {folders: true}), keyAction('a', {ctrl: true, folders: true}), keyAction(' ', {folders: true}), keyAction('n', {})]")
    assert _run(tmp_path, expr) == [None, None, "down", None, None, None, "mark"]


def test_marks_on_other_pages_are_counted(tmp_path: Path):
    assert _run(tmp_path, "offPageCount(['a', 'b', 'x', 'y'], ['a', 'b', 'c'])") == 2
    assert _run(tmp_path, "[offPageCount([], ['a']), offPageCount(new Set(['a']), ['a'])]") == [0, 0]


def test_an_anchor_from_another_page_is_replaced(tmp_path: Path):
    assert _run(tmp_path, "[validAnchor(['a', 'b'], 'b', 'a'), validAnchor(['a', 'b'], 'zz', 'a'), validAnchor(['a'], '', 'a')]") == ["b", "a", "a"]
