"""The page shell: the files in web/ make one offline document with a sidebar and a theme switch."""

import re

from partition_auditor.ui import _PAGE


def test_the_page_is_one_document_made_from_the_three_files():
    assert "<!--APP_CSS-->" not in _PAGE and "<!--APP_JS-->" not in _PAGE
    assert _PAGE.count("<style>") == 1 and _PAGE.count("<script>") == 1


def test_the_sidebar_holds_the_tabs_and_the_switches():
    nav = _PAGE[_PAGE.index('<nav id="sidebar"') : _PAGE.index("</nav>")]
    for needle in ('id="tab-scan"', 'id="tab-files"', 'id="tab-export"', 'id="tab-help"', 'id="theme-toggle"', 'id="nav-toggle"'):
        assert needle in nav, needle


def test_the_page_stays_offline():
    # A stored private file name must never go to another host: no remote asset, font or script.
    assert not re.search(r"""(src|href)=["']?(https?:)?//""", _PAGE)
    assert not re.search(r"url\(\s*[\"']?(https?:)?//", _PAGE)
    assert "@import" not in _PAGE


def test_the_dark_theme_follows_the_system_unless_one_is_chosen():
    assert "prefers-color-scheme: dark" in _PAGE
    assert ':root:not([data-theme])' in _PAGE and ':root[data-theme="dark"]' in _PAGE
