"""Decision lists follow FINAL_PLAN.md §6 and §9. No network and no source writes."""

from pathlib import Path

from partition_auditor.controller import run_scan
from partition_auditor.db import Database
from partition_auditor.engine import DecisionContext, decide_all, load_rules
from partition_auditor.manual_review import MANUAL_REVIEW_REASON
from partition_auditor.models import make_record
from tests.fs_snapshot import content_snapshot, metadata_snapshot


def _ctx() -> DecisionContext:
    return DecisionContext(rules=load_rules())


def _file(rel: str, **kwargs):
    name = rel.split("/")[-1]
    ext = name.rsplit(".", 1)[-1].casefold() if "." in name else ""
    return make_record(path="D:/" + rel.replace("/", "\\"), rel_path=rel, name=name, ext=ext, size=10, **kwargs)


def test_system_binary_is_list_2_and_a_personal_file_inside_windows_is_not():
    dll = _file("Windows/System32/kernel32.dll", magic_type="pe")
    photo = _file("Windows/System32/holiday.jpg", magic_type="jpeg")
    decide_all([dll, photo], _ctx())
    assert dll.pool == "A"
    assert dll.list_ == "2"
    assert dll.confidence == 1.0
    assert dll.evidence["safety_rules_satisfied"] is True
    assert photo.list_ == "1"
    assert photo.list_ != "2"


def test_user_pdf_is_keep_and_cache_temp_file_is_list_2():
    pdf = _file("Users/Jan/Documents/umowa.pdf", magic_type="pdf", extraction_status="full", content_sample="Umowa")
    temp = _file("Users/Jan/AppData/Local/Temp/x.tmp")
    decide_all([pdf, temp], _ctx())
    assert pdf.pool == "B"
    assert pdf.list_ == "1"
    assert pdf.subcategory == "KEEP_HIGH_VALUE"
    assert temp.pool == "A"
    assert temp.list_ == "2"
    assert "cache" in temp.reasons[0]


def test_access_denied_reparse_and_recycle_are_register_3():
    denied = _file("Users/Jan/secret.doc", scan_error="UNSCANNED_ACCESS_DENIED")
    link = _file("Users/Jan/link.txt", is_reparse_point=True)
    trash = _file("$Recycle.Bin/S-1-5-21/a.txt")
    decide_all([denied, link, trash], _ctx())
    assert denied.list_ == "3"
    assert denied.subcategory == "UNSCANNED_ACCESS_DENIED"
    assert link.list_ == "3"
    assert link.scan_error == "UNSCANNED_REPARSE_POINT"
    assert trash.list_ == "3"
    assert trash.scan_error == "RECYCLE_BIN"
    assert all(rec.list_ != "2" for rec in (denied, link, trash))


def test_unsupported_formats_stay_review_even_if_the_model_says_delete():
    records = []
    for rel in ("old.doc", "sheet.xls", "deck.ppt", "mail.pst", "pack.7z", "pack.rar"):
        rec = _file("Users/Jan/Documents/" + rel)
        rec.ai = {
            "valid": True,
            "result": {
                "verdict": "DELETE",
                "confidence": 0.99,
                "reasons": ["model"],
                "uncertainties": [],
                "category": "unknown",
                "contains_personal_data": False,
                "contains_unique_user_content": False,
            },
        }
        records.append(rec)
    decide_all(records, _ctx())
    for rec in records:
        assert rec.list_ == "1"
        assert rec.verdict == "REVIEW"
        assert MANUAL_REVIEW_REASON in rec.reasons
        assert rec.list_ != "2"


def test_model_delete_below_90_percent_is_not_list_2():
    rec = _file("Users/Jan/misc.bin")
    rec.ai = {
        "valid": True,
        "result": {
            "verdict": "DELETE",
            "confidence": 0.8,
            "reasons": ["looks temporary"],
            "uncertainties": [],
            "category": "cache",
            "contains_personal_data": False,
            "contains_unique_user_content": False,
        },
    }
    decide_all([rec], _ctx())
    assert rec.list_ == "1"
    assert rec.evidence.get("near_threshold") is True


def test_confident_model_delete_of_a_cache_file_can_be_list_2():
    rec = _file("Users/Jan/AppData/Local/Temp/cache.tmp")
    rec.extraction_status = "none"
    rec.ai = {
        "valid": True,
        "result": {
            "verdict": "DELETE",
            "confidence": 0.96,
            "reasons": ["regenerable cache"],
            "uncertainties": [],
            "category": "cache",
            "contains_personal_data": False,
            "contains_unique_user_content": False,
        },
    }
    decide_all([rec], _ctx())
    assert rec.pool == "A" or rec.list_ == "2"
    assert rec.list_ == "2"
    assert rec.confidence >= 0.90


def test_extension_mismatch_never_reaches_list_2():
    rec = _file("Users/Jan/Downloads/notes.txt", ext_mismatch=True, magic_type="jpeg")
    rec.ai = {
        "valid": True,
        "result": {
            "verdict": "DELETE",
            "confidence": 0.99,
            "reasons": ["model"],
            "uncertainties": [],
            "category": "unknown",
            "contains_personal_data": False,
            "contains_unique_user_content": False,
        },
    }
    decide_all([rec], _ctx())
    assert rec.list_ == "1"


def test_duplicate_of_a_kept_file_stays_on_list_1():
    keep = _file("Users/Jan/Documents/umowa.pdf", magic_type="pdf", quick_hash="same")
    copy = _file("Users/Jan/Downloads/umowa-copy.pdf", magic_type="pdf", quick_hash="same")
    decide_all([keep, copy], _ctx())
    assert keep.list_ == "1"
    assert copy.list_ == "1"
    assert copy.subcategory == "REVIEW_DUPLICATE"
    assert copy.dup_of == keep.path


def test_every_file_has_a_list_and_a_reason():
    files = [
        _file("Windows/readme.txt"),
        _file("loose.bin"),
        _file("Users/Jan/notes.txt"),
    ]
    decide_all(files, _ctx())
    for rec in files:
        assert rec.list_ in {"1", "2", "3"}
        assert rec.reasons


def test_scan_writes_the_three_reports_and_does_not_modify_the_source(tmp_path: Path):
    source = tmp_path / "part"
    (source / "Windows" / "System32").mkdir(parents=True)
    (source / "Windows" / "System32" / "kernel32.dll").write_bytes(b"MZ" + b"\x00" * 32)
    docs = source / "Users" / "Jan" / "Documents"
    docs.mkdir(parents=True)
    (docs / "umowa.pdf").write_bytes(b"%PDF-1.4\nhello")
    (docs / "old.doc").write_bytes(b"\xd0\xcf\x11\xe0")
    from PIL import Image

    Image.new("RGB", (8, 8), "red").save(docs / "foto.jpg")
    before_meta = metadata_snapshot(source)
    before_content = content_snapshot(source)
    summary = run_scan(source, tmp_path / "out", enable_ai=False)
    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content
    out = tmp_path / "out"
    for name in (
        "keep_review.md",
        "delete_candidates_over_90.md",
        "unscanned_and_errors.md",
        "near_threshold_70_90.md",
        "duplicate_groups.md",
        "report.md",
        "report.html",
        "summary.json",
        "scan_config.json",
    ):
        assert (out / name).is_file(), name
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "List 1" in html and "List 2" in html and "Register 3" in html
    assert "kernel32.dll" in (out / "delete_candidates_over_90.md").read_text(encoding="utf-8")
    assert "umowa.pdf" in (out / "keep_review.md").read_text(encoding="utf-8")
    assert MANUAL_REVIEW_REASON in (out / "keep_review.md").read_text(encoding="utf-8")
    with Database(summary.database) as db:
        dll = next(rec for rec in db.iter_files() if rec.name == "kernel32.dll")
        doc = next(rec for rec in db.iter_files() if rec.name == "old.doc")
        assert dll.list_ == "2"
        assert doc.list_ == "1"
        assert doc.verdict == "REVIEW"
    thumbs = list((out / "thumbnails").glob("*.jpg")) if (out / "thumbnails").exists() else []
    assert thumbs
    assert content_snapshot(source) == before_content
