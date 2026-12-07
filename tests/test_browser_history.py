"""Browser download history, opened so SQLite cannot create a journal on the source."""

import sqlite3
from pathlib import Path

from partition_auditor.browser_history import read_history
from tests.fs_snapshot import content_snapshot, metadata_snapshot


def _chrome(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, tab_url TEXT)")
    conn.execute("CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT)")
    conn.execute(
        "INSERT INTO downloads (id, target_path, tab_url) VALUES (1, ?, ?)",
        (r"C:\Users\Jan\Downloads\umowa.pdf", "https://tab.example/page"),
    )
    conn.execute(
        "INSERT INTO downloads_url_chains (id, chain_index, url) VALUES (1, 0, ?)",
        ("https://example.pl/umowa.pdf",),
    )
    conn.commit()
    conn.close()


def _firefox(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT)")
    conn.execute("CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_type INTEGER)")
    conn.execute("CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute(
        "CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER, anno_attribute_id INTEGER, content TEXT)"
    )
    conn.execute("INSERT INTO moz_places (id, url) VALUES (1, 'https://example.pl/list.pdf')")
    conn.execute("INSERT INTO moz_historyvisits (place_id, visit_type) VALUES (1, 7)")
    conn.execute("INSERT INTO moz_anno_attributes (id, name) VALUES (1, 'downloads/destinationFileURI')")
    conn.execute(
        "INSERT INTO moz_annos (place_id, anno_attribute_id, content) VALUES (1, 1, ?)",
        ("file:///C:/Users/Jan/Downloads/list.pdf",),
    )
    conn.commit()
    conn.close()


def test_chrome_history_is_read_without_writing_beside_the_file(tmp_path: Path):
    source = tmp_path / "part"
    history = source / "Users" / "Jan" / "AppData" / "Local" / "Google" / "Chrome" / "User Data" / "Default"
    history.mkdir(parents=True)
    db_path = history / "History"
    _chrome(db_path)
    before_meta = metadata_snapshot(source)
    before_content = content_snapshot(source)

    rows, issue = read_history(str(db_path))

    assert issue is None
    assert len(rows) == 1
    assert rows[0].target_path == r"C:\Users\Jan\Downloads\umowa.pdf"
    assert rows[0].url == "https://example.pl/umowa.pdf"
    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content
    names = {path.name for path in history.iterdir()}
    assert names == {"History"}


def test_firefox_places_yields_the_download_url_and_destination(tmp_path: Path):
    places = tmp_path / "places.sqlite"
    _firefox(places)
    rows, issue = read_history(str(places))
    assert issue is None
    assert rows[0].url == "https://example.pl/list.pdf"
    assert rows[0].target_path == r"C:\Users\Jan\Downloads\list.pdf"


def test_a_database_without_history_tables_is_an_issue_not_an_exception(tmp_path: Path):
    path = tmp_path / "empty.sqlite"
    sqlite3.connect(path).close()
    rows, issue = read_history(str(path))
    assert rows == []
    assert issue is not None
