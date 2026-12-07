"""The scan stores the application map and download history only under the output path."""

import sqlite3
from pathlib import Path

from partition_auditor.controller import run_scan
from partition_auditor.db import Database
from tests.fs_snapshot import content_snapshot, metadata_snapshot
from tests.hive_bytes import hive_bytes, key


def test_scan_reads_hives_and_history_without_changing_the_source(tmp_path: Path):
    source = tmp_path / "part"
    software = source / "Windows" / "System32" / "config"
    software.mkdir(parents=True)
    uninstall = key(
        "Uninstall",
        key("Foo", DisplayName="Foo App", InstallLocation=r"C:\Program Files\Foo"),
    )
    current = key("CurrentVersion", uninstall)
    blob = hive_bytes("ROOT", [key("Microsoft", key("Windows", current))], hive_name="SOFTWARE")
    (software / "SOFTWARE").write_bytes(blob)
    (software / "SOFTWARE.LOG").write_bytes(b"log-should-stay")

    history_dir = source / "Users" / "Jan" / "AppData" / "Local" / "Google" / "Chrome" / "User Data" / "Default"
    history_dir.mkdir(parents=True)
    history = history_dir / "History"
    conn = sqlite3.connect(history)
    conn.execute("CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, tab_url TEXT)")
    conn.execute("CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT)")
    conn.execute(
        "INSERT INTO downloads (id, target_path, tab_url) VALUES (1, ?, ?)",
        (r"C:\Users\Jan\Downloads\umowa.pdf", "https://tab.example/"),
    )
    conn.execute(
        "INSERT INTO downloads_url_chains (id, chain_index, url) VALUES (1, 0, ?)",
        ("https://example.pl/umowa.pdf",),
    )
    conn.commit()
    conn.close()

    bad = source / "Users" / "Jan" / "NTUSER.DAT"
    bad.parent.mkdir(parents=True, exist_ok=True)
    bad.write_bytes(b"this is not a hive")

    before_meta = metadata_snapshot(source)
    before_content = content_snapshot(source)
    output = tmp_path / "audit"
    summary = run_scan(source, output)

    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content
    report = output / "registry_map.md"
    assert report.is_file()
    text = report.read_text(encoding="utf-8")
    assert "Foo App" in text
    assert "https://example.pl/umowa.pdf" in text
    assert "not a hive" in text.lower() or "Invalid REGF" in text or "REGF" in text
    with Database(summary.database) as db:
        names = [row["name"] for row in db.list_installed_apps()]
        assert "Foo App" in names
        urls = [row["url"] for row in db.list_downloads()]
        assert "https://example.pl/umowa.pdf" in urls
        assert db.list_issues()
