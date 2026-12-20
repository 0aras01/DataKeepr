import pytest

from partition_auditor.db import Database
from partition_auditor.models import make_record


def _sample(**overrides):
    fields = {
        "path": r"D:\Users\Jan\Documents\umowa.pdf",
        "rel_path": "Users/Jan/Documents/umowa.pdf",
        "name": "umowa.pdf",
        "ext": "pdf",
        "size": 12345,
        "owner_sid": "S-1-5-21-1000",
        "zone_id": 3,
        "zone_host": "https://example.pl",
        "ads_names": ["Zone.Identifier", "favicon"],
        "magic_type": "pdf",
        "quick_hash": "abc123",
        "scan_error": None,
        "pool": "B",
        "verdict": "KEEP",
        "confidence": 0.98,
        "subcategory": "KEEP_HIGH_VALUE",
        "list_": "1",
        "reasons": ["Legal document", "Contains contract terms"],
        "evidence": {"rule": "pool_b", "model": "test-model", "prompt_version": 1},
        "ai": {"category": "legal_document", "language": "pl"},
        "content_sample": "Umowa o świadczenie usług…",
        "summary": "A service contract.",
        "language": "pl",
        "dup_of": None,
    }
    fields.update(overrides)
    return make_record(**fields)


def test_record_roundtrip_preserves_every_field(tmp_path):
    db = Database(tmp_path / "out" / "audit.sqlite")
    db.open()
    rec = _sample()
    db.upsert_file(rec)
    got = db.get_file(rec.path)
    assert got == rec


def test_open_creates_parent_dirs_and_uses_wal(tmp_path):
    db = Database(tmp_path / "a" / "b" / "audit.sqlite")
    db.open()
    assert db.journal_mode() == "wal"
    assert (tmp_path / "a" / "b" / "audit.sqlite").exists()


def test_upsert_replaces_existing_row_instead_of_duplicating(tmp_path):
    db = Database(tmp_path / "audit.sqlite")
    db.open()
    db.upsert_file(_sample())
    db.upsert_file(_sample(verdict="REVIEW", list_="1", subcategory="REVIEW_POSSIBLE_VALUE"))
    assert db.count() == 1
    assert db.get_file(r"D:\Users\Jan\Documents\umowa.pdf").verdict == "REVIEW"


def test_count_filters_by_list_and_pool(tmp_path):
    db = Database(tmp_path / "audit.sqlite")
    db.open()
    db.upsert_file(_sample())
    db.upsert_file(_sample(path=r"D:\Windows\System32\kernel32.dll", rel_path="Windows/System32/kernel32.dll",
                           name="kernel32.dll", ext="dll", pool="A", verdict="DELETE", list_="2",
                           subcategory=None, confidence=1.0))
    db.upsert_file(_sample(path=r"D:\x.locked", rel_path="x.locked", name="x.locked", ext="locked",
                           pool=None, verdict=None, list_="3", subcategory="UNSCANNED_ACCESS_DENIED",
                           scan_error="UNSCANNED_ACCESS_DENIED"))
    assert db.count() == 3
    assert db.count("list_ = '2'") == 1
    assert db.count("pool = 'B'") == 1
    assert db.count("scan_error IS NOT NULL") == 1


def test_meta_roundtrip_and_defaults(tmp_path):
    db = Database(tmp_path / "audit.sqlite")
    db.open()
    assert db.get_meta("source_root") is None
    db.set_meta("source_root", "D:\\")
    db.set_meta("rule_version", "1")
    assert db.get_meta("source_root") == "D:\\"
    assert db.get_meta("missing", "fallback") == "fallback"


def test_fts_search_finds_files_by_path_and_content_sample(tmp_path):
    db = Database(tmp_path / "audit.sqlite")
    db.open()
    db.upsert_file(_sample())
    db.upsert_file(_sample(path=r"D:\Users\Jan\Pictures\IMG_1.jpg", rel_path="Users/Jan/Pictures/IMG_1.jpg",
                           name="IMG_1.jpg", ext="jpg", content_sample=None, summary="Vacation photo 2019"))
    assert db.search("umowa") == [r"D:\Users\Jan\Documents\umowa.pdf"]
    assert db.search("vacation") == [r"D:\Users\Jan\Pictures\IMG_1.jpg"]
    assert db.search("kernel32") == []


def test_iter_files_returns_records_ordered_by_path(tmp_path):
    db = Database(tmp_path / "audit.sqlite")
    db.open()
    db.upsert_file(_sample(path=r"D:\b.txt", rel_path="b.txt", name="b.txt", ext="txt"))
    db.upsert_file(_sample(path=r"D:\a.txt", rel_path="a.txt", name="a.txt", ext="txt"))
    paths = [r.path for r in db.iter_files()]
    assert paths == [r"D:\a.txt", r"D:\b.txt"]


def test_polish_characters_in_paths_survive(tmp_path):
    db = Database(tmp_path / "audit.sqlite")
    db.open()
    p = r"D:\Users\Jan\Zdjęcia\Święta\Boże Narodzenie ąęł.pdf"
    db.upsert_file(_sample(path=p, rel_path="Users/Jan/Zdjęcia/Święta/Boże Narodzenie ąęł.pdf",
                           name="Boże Narodzenie ąęł.pdf"))
    assert db.get_file(p).name == "Boże Narodzenie ąęł.pdf"
    assert db.search("święta") == [p]


def test_owner_decisions_are_kept_for_files_only(tmp_path):
    db = Database(tmp_path / "audit.sqlite")
    db.open()
    rec = _sample()
    folder = _sample(path=r"D:\Users\Jan\Documents", rel_path="Users/Jan/Documents", name="Documents", ext="", is_dir=True)
    db.upsert_files([rec, folder])
    with pytest.raises(ValueError):
        db.set_owner_decisions([rec.path], "maybe")
    assert db.set_owner_decisions([folder.path], "keep") == 0
    assert db.set_owner_decisions([rec.path, r"D:\elsewhere.txt"], "keep", note="umowa") == 1
    stored = db.owner_decisions()
    assert list(stored) == [rec.path]
    assert set(stored[rec.path]) == {"decision", "note", "seen_size", "seen_mtime", "decided_at"}
    assert (stored[rec.path]["decision"], stored[rec.path]["note"], stored[rec.path]["seen_size"]) == ("keep", "umowa", 12345)
    assert db.set_owner_decisions([rec.path], "discard") == 1
    assert db.owner_decisions()[rec.path]["decision"] == "discard"
    assert db.set_owner_decisions([rec.path, folder.path], None) == 1
    assert db.owner_decisions() == {}
    db.close()
