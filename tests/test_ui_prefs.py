"""The remembered page settings: parsing and the next theme, run with node and a stub localStorage."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from partition_auditor.ui import _PAGE

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
START = "// <prefs-logic>"
END = "// </prefs-logic>"


def _run(tmp_path: Path, expression: str):
    block = _PAGE[_PAGE.index(START) : _PAGE.index(END)]
    script = tmp_path / "prefs.js"
    script.write_text(block + "\nconsole.log(JSON.stringify(" + expression + "));\n", encoding="utf-8")
    done = subprocess.run(["node", str(script)], check=False, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


@pytest.mark.parametrize("raw", ["[]", "null", '"x"', "7", "{broken", "", "true"])
def test_stored_junk_means_no_settings(tmp_path: Path, raw: str):
    assert _run(tmp_path, f"parsePrefs({json.dumps(raw)})") == {}


def test_a_stored_object_is_kept(tmp_path: Path):
    assert _run(tmp_path, "parsePrefs('{\"theme\":\"dark\",\"navMin\":true}')") == {"theme": "dark", "navMin": True}


def test_the_first_click_on_an_empty_profile_changes_the_theme(tmp_path: Path):
    assert _run(tmp_path, "nextTheme({})") == "light"
    assert _run(tmp_path, "nextTheme({theme: 'bogus'})") == "light"
    assert _run(tmp_path, "[nextTheme({theme: 'light'}), nextTheme({theme: 'dark'}), currentTheme({theme: 5})]") == ["dark", "system", "system"]


def test_remember_keeps_the_theme_and_panel_state(tmp_path: Path):
    assert "Object.assign(uiPrefs(), data)" in _PAGE
    assert _run(tmp_path, "Object.assign(parsePrefs('{\"theme\":\"dark\",\"detailsMin\":true}'), {source: 'D:/'})") == {
        "theme": "dark",
        "detailsMin": True,
        "source": "D:/",
    }
