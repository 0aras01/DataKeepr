"""Decision lists follow FINAL_PLAN.md §6 and §9. No network and no source writes."""

from pathlib import Path

from partition_auditor.controller import run_scan
from partition_auditor.db import Database
from partition_auditor.engine import DecisionContext, decide_all, load_rules
from partition_auditor.manual_review import MANUAL_REVIEW_REASON
from partition_auditor.models import FileRecord, make_record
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


def _ai_result(**overrides):
    payload = {
        "verdict": "KEEP",
        "confidence": 0.95,
        "reasons": ["model"],
        "uncertainties": [],
        "category": "system",
        "origin_assessment": "probably_system",
        "contains_personal_data": False,
        "contains_financial_or_legal_information": False,
        "contains_unique_user_content": False,
    }
    payload.update(overrides)
    return {"valid": True, "result": payload}


def test_reusable_model_keep_becomes_a_delete_candidate():
    rec = _file("Program Files/Foo/misc.bin")
    rec.ai = _ai_result(category="system", origin_assessment="probably_system")
    decide_all([rec], _ctx())
    assert rec.pool == "C"
    assert rec.verdict == "DELETE"
    assert rec.list_ == "2"
    assert any("obtainable again" in reason for reason in rec.reasons)


def test_personal_signal_overrides_the_reusable_category():
    rec = _file("Users/Jan/misc.bin")
    rec.ai = _ai_result(category="system", contains_personal_data=True)
    decide_all([rec], _ctx())
    assert rec.verdict == "KEEP"
    assert rec.list_ == "1"
    assert rec.subcategory == "KEEP_HIGH_VALUE"


def test_model_delete_held_off_list_2_says_which_safety_rule_blocked_it():
    # Seen on a real scan: a public tool's .zip got DELETE 0.99 from the model but
    # stayed REVIEW, and the report showed only the model's case for deleting it.
    rec = _file("Tools/Dependencies_x64_Release.zip", magic_type="zip")
    rec.ai = _ai_result(
        verdict="DELETE",
        confidence=0.99,
        category="archive",
        origin_assessment="probably_download",
        reasons=["public release, can be downloaded again"],
    )
    decide_all([rec], _ctx())
    assert rec.list_ == "1"
    assert rec.verdict == "REVIEW"
    assert "safety rules blocked List 2: personal-type file" in rec.reasons


def test_reusable_model_keep_with_a_blocker_stays_review():
    rec = _file("Users/Jan/Downloads/setup.bin", zone_id=3)
    rec.ai = _ai_result(category="download", origin_assessment="probably_download", confidence=0.8)
    decide_all([rec], _ctx())
    assert rec.list_ == "1"
    assert rec.verdict == "REVIEW"
    assert rec.list_ != "2"


def test_pool_b_keep_is_demoted_when_the_model_says_reusable():
    rec = _file("Users/Jan/Documents/instrukcja.pdf", magic_type="pdf")
    rec.ai = _ai_result(category="download", origin_assessment="probably_download")
    decide_all([rec], _ctx())
    assert rec.pool == "B"
    assert rec.verdict == "REVIEW"
    assert rec.list_ == "1"
    assert rec.subcategory == "REVIEW_POSSIBLE_VALUE"
    assert "pool B" in rec.reasons[0]


def test_pool_b_keep_survives_when_the_model_claims_personal_data():
    rec = _file("Users/Jan/Documents/umowa.pdf", magic_type="pdf")
    rec.ai = _ai_result(category="download", contains_unique_user_content=True)
    decide_all([rec], _ctx())
    assert rec.pool == "B"
    assert rec.verdict == "KEEP"
    assert rec.subcategory == "KEEP_HIGH_VALUE"


def test_old_file_is_never_automatically_deleted_by_the_model():
    import time as _time

    old = _time.time() - 16 * 365.25 * 86400
    rec = _file("Program Files/Foo/misc.bin", mtime=old, ctime=old)
    rec.ai = _ai_result(verdict="DELETE", category="cache", origin_assessment="probably_cache")
    decide_all([rec], _ctx())
    assert rec.list_ == "1"
    assert rec.verdict == "REVIEW"
    assert any("older than" in reason for reason in rec.reasons)


def test_recent_confident_model_delete_still_reaches_list_2():
    rec = _file("Program Files/Foo/misc.bin", mtime=1700000000.0, ctime=1700000000.0)
    rec.ai = _ai_result(verdict="DELETE", category="cache", origin_assessment="probably_cache")
    decide_all([rec], _ctx())
    assert rec.list_ == "2"
    assert rec.verdict == "DELETE"


def test_label_image_formats_are_never_deleted_on_the_model_word():
    """A courier label / document scan saved as PNG, WEBP, TIFF, GIF or BMP — or
    with no extension at all — is personal-type, not a download to delete."""
    cases = [
        ("Skan/etykieta_DPD.png", "png"),
        ("Skan/etykieta_DPD.webp", "riff"),
        ("Skan/etykieta_DPD.tif", None),
        ("Skan/etykieta_DPD.tiff", None),
        ("Skan/etykieta_DPD.gif", "gif"),
        ("Skan/etykieta_DPD.bmp", None),
        ("Skan/etykieta_DPD", "jpeg"),
    ]
    records = []
    for rel, magic in cases:
        rec = _file(rel, magic_type=magic, mtime=1700000000.0, ctime=1700000000.0)
        rec.ai = _ai_result(
            verdict="DELETE", confidence=0.97, category="download", origin_assessment="probably_download"
        )
        records.append(rec)
    decide_all(records, _ctx())
    for rec in records:
        assert rec.list_ == "1", rec.path
        assert rec.verdict == "REVIEW", rec.path
        assert rec.evidence.get("safety_rules_satisfied") is False, rec.path


def test_signed_executable_is_a_list_2_candidate():
    rec = _file("Test1/AnyDesk.exe", magic_type="pe", mtime=1700000000.0, ctime=1700000000.0)
    rec.evidence["authenticode"] = {"status": "valid", "code": "0x00000000"}
    decide_all([rec], _ctx())
    assert rec.list_ == "2"
    assert rec.verdict == "DELETE"
    assert rec.confidence == 1.0
    assert rec.evidence["rule"] == "signed_executable"
    assert "Authenticode" in rec.reasons[0]


def test_unsigned_or_tampered_executable_stays_review():
    for status in ("unsigned", "invalid"):
        rec = _file("Test1/tool.exe", magic_type="pe", mtime=1700000000.0, ctime=1700000000.0)
        rec.evidence["authenticode"] = {"status": status, "code": "0x800B0100"}
        decide_all([rec], _ctx())
        assert rec.list_ == "1", status
        assert rec.verdict == "REVIEW", status
        assert rec.evidence["rule"] == "unsigned_executable", status
        assert any("digital signature" in reason for reason in rec.reasons), status


def test_signed_dll_is_a_list_2_candidate_and_an_unsigned_one_stays_review():
    for status, expected_list, expected_rule in (
        ("valid", "2", "signed_executable"),
        ("unsigned", "1", "unsigned_executable"),
    ):
        rec = _file("Test1/helper.dll", magic_type="pe", mtime=1700000000.0, ctime=1700000000.0)
        rec.evidence["authenticode"] = {"status": status, "code": "0x00000000"}
        decide_all([rec], _ctx())
        assert rec.list_ == expected_list, status
        assert rec.evidence["rule"] == expected_rule, status


def test_copy_of_a_member_of_the_archive_next_to_it_is_a_list_2_candidate():
    # Tools/Pack.zip unpacked into Tools/Pack/: same path and size as a member means the
    # archive, which never reaches List 2 itself, still holds the file.
    archive = _file("Tools/Pack.zip", magic_type="zip")
    archive.evidence["archive_sizes"] = {"bin/lib.dll": 10, "settings.ini": 10, "readme.txt": 10}
    copy = _file("Tools/Pack/bin/lib.dll", magic_type="pe")
    edited = _file("Tools/Pack/settings.ini")
    edited.size = 11  # changed after unpacking: the archive no longer holds this version
    kept = _file("Tools/Pack/readme.txt")
    kept.ai = _ai_result(verdict="KEEP", category="document", origin_assessment="user_created")
    extra = _file("Tools/Pack/notes.txt")  # not in the archive
    decide_all([archive, copy, edited, kept, extra], _ctx())
    assert copy.list_ == "2"
    assert copy.evidence["rule"] == "archive_copy"
    assert "Tools/Pack.zip" in copy.reasons[0]
    assert edited.evidence.get("rule") != "archive_copy"
    assert kept.verdict == "KEEP"
    assert extra.evidence.get("rule") != "archive_copy"
    assert archive.list_ == "1"


def test_signed_executable_in_a_protected_area_reaches_list_2():
    # The valid signature is the second proof a protected area asks for.
    rec = _file("Users/Jan/Desktop/setup.exe", magic_type="pe", mtime=1700000000.0, ctime=1700000000.0)
    rec.evidence["authenticode"] = {"status": "valid", "code": "0x00000000"}
    decide_all([rec], _ctx())
    assert rec.list_ == "2"
    assert rec.verdict == "DELETE"


def test_signed_executable_named_unique_by_the_folder_pass_stays_review():
    rec = _file("Users/Jan/Desktop/setup.exe", magic_type="pe", mtime=1700000000.0, ctime=1700000000.0)
    rec.evidence["authenticode"] = {"status": "valid", "code": "0x00000000"}
    rec.evidence["folder_role"] = {"role": "mixed", "what": "desk", "named_unique": True}
    decide_all([rec], _ctx())
    assert rec.list_ == "1"
    assert rec.verdict == "REVIEW"
    assert rec.evidence.get("demoted_from_list_2") is True


def _model_delete_in_protected_area(rel: str = "Users/Jan/Desktop/SDK/lib/settings.json", *, confidence: float = 0.97,
                                    role: str = "reproducible"):
    rec = _file(rel)
    rec.ai = _ai_result(verdict="DELETE", confidence=confidence, category="download", origin_assessment="probably_download")
    rec.evidence["folder_role"] = {"role": role, "what": "an SDK", "named_unique": False}
    decide_all([rec], _ctx())
    return rec


def test_model_delete_in_a_protected_area_needs_a_reproducible_folder():
    assert _model_delete_in_protected_area().list_ == "2"
    mixed = _model_delete_in_protected_area(role="mixed")
    assert mixed.list_ == "1"
    assert any("protected area" in reason for reason in mixed.reasons)


def test_model_delete_in_a_protected_area_needs_confidence_095():
    rec = _model_delete_in_protected_area(confidence=0.92)
    assert rec.list_ == "1"
    assert any("protected area" in reason for reason in rec.reasons)


def test_visual_studio_cache_in_a_protected_area_stays_review():
    # Owner decision: .vs/ and ipch/ are reviewed by hand.
    for rel in ("Users/Jan/Desktop/App/.vs/App/v16/.suo", "Users/Jan/Desktop/App/ipch/AutoPCH/x.ipch"):
        assert _model_delete_in_protected_area(rel).list_ == "1", rel


def test_executable_without_signature_evidence_keeps_its_review_path():
    rec = _file("Test1/tool.exe", magic_type="pe")
    decide_all([rec], _ctx())
    assert rec.list_ == "1"
    assert rec.reasons


def test_old_rule_based_system_file_stays_on_list_2():
    import time as _time

    old = _time.time() - 20 * 365.25 * 86400
    dll = _file("Windows/System32/kernel32.dll", magic_type="pe", mtime=old, ctime=old)
    decide_all([dll], _ctx())
    assert dll.pool == "A"
    assert dll.list_ == "2"
    assert dll.verdict == "DELETE"


def _driver_pkg(prefix: str = "DRIVERS/Pkg", **extra):
    """A realistic driver package: wrapper root + Win32 folder with inf/cat/sys/hex."""
    files = [
        _file(f"{prefix}/Autorun.inf"),
        _file(f"{prefix}/Setup.exe", magic_type="pe"),
        _file(f"{prefix}/Win32/net.inf", content_sample='[Version]\nProviderName="Intel"\nClass=Display\n'),
        _file(f"{prefix}/Win32/net.cat"),
        _file(f"{prefix}/Win32/drv.sys", magic_type="pe"),
        _file(f"{prefix}/Win32/fw.hex"),
        _file(f"{prefix}/Custom/lang.ctm"),
    ]
    for rel, kwargs in extra.items():
        files.append(_file(f"{prefix}/{rel}", **kwargs))
    return files


def test_driver_package_folder_reaches_list_2_without_ai():
    files = _driver_pkg()
    decide_all(files, _ctx())
    by_name = {rec.name: rec for rec in files}
    for name in ("net.inf", "net.cat", "drv.sys", "fw.hex", "lang.ctm", "Setup.exe", "Autorun.inf"):
        rec = by_name[name]
        assert rec.pool == "A", name
        assert rec.list_ == "2", name
        assert rec.verdict == "DELETE", name
        assert any("driver package" in reason for reason in rec.reasons), name
        assert rec.evidence.get("driver_package"), name


def test_driver_package_vendor_comes_from_the_inf_sample():
    files = _driver_pkg()
    decide_all(files, _ctx())
    sys_rec = next(rec for rec in files if rec.name == "drv.sys")
    assert "Intel" in sys_rec.evidence["driver_package"]["vendor"]


def test_driver_package_vendor_resolves_provider_tokens_from_strings():
    files = _driver_pkg()
    inf = next(rec for rec in files if rec.name == "net.inf")
    inf.content_sample = (
        '[Version]\nClass=Bluetooth\nProvider=%BRCM%\n\n[Strings]\nBRCM="Broadcom"\n'
    )
    decide_all(files, _ctx())
    sys_rec = next(rec for rec in files if rec.name == "drv.sys")
    assert sys_rec.evidence["driver_package"]["vendor"] == "Broadcom"


def test_driver_package_vendor_accepts_plain_provider():
    files = _driver_pkg()
    inf = next(rec for rec in files if rec.name == "net.inf")
    inf.content_sample = "[Version]\nProvider=Realtek\nClass=Net\n"
    decide_all(files, _ctx())
    sys_rec = next(rec for rec in files if rec.name == "drv.sys")
    assert sys_rec.evidence["driver_package"]["vendor"] == "Realtek"


def test_personal_files_inside_a_driver_package_stay_out_of_list_2():
    files = _driver_pkg(**{"Custom/EULA/license.rtf": {}, "svcpack/logo.jpg": {"magic_type": "jpeg"}})
    decide_all(files, _ctx())
    for name in ("license.rtf", "logo.jpg"):
        rec = next(r for r in files if r.name == name)
        assert rec.list_ == "1", name
        assert rec.list_ != "2", name


def test_driver_package_rule_never_fires_in_a_protected_area():
    for prefix in ("Users/Jan/Downloads/Pkg", "Backup/Pkg"):
        files = _driver_pkg(prefix)
        decide_all(files, _ctx())
        assert all(rec.list_ != "2" for rec in files), prefix


def test_inf_without_binaries_is_not_a_driver_package():
    files = [_file("Tools/misc/settings.inf"), _file("Tools/misc/notes.txt")]
    decide_all(files, _ctx())
    assert all(rec.list_ != "2" for rec in files)


def test_personal_ai_signal_excludes_a_file_from_its_driver_package():
    files = _driver_pkg()
    cat = next(rec for rec in files if rec.name == "net.cat")
    cat.ai = _ai_result(verdict="KEEP", contains_personal_data=True)
    decide_all(files, _ctx())
    assert cat.list_ == "1"
    assert cat.verdict == "KEEP"


def test_extension_mismatch_inside_a_driver_package_stays_out_of_list_2():
    files = _driver_pkg(**{"Win32/odd.sys": {"magic_type": "jpeg", "ext_mismatch": True}})
    decide_all(files, _ctx())
    odd = next(rec for rec in files if rec.name == "odd.sys")
    assert odd.list_ != "2"


def test_scan_of_a_driver_tree_writes_a_package_report(tmp_path: Path):
    source = tmp_path / "part"
    pkg = source / "Pkg" / "Win32"
    pkg.mkdir(parents=True)
    (source / "Pkg" / "Autorun.inf").write_text("[autorun]\nopen=Setup.exe\n", encoding="utf-8")
    (source / "Pkg" / "Setup.exe").write_bytes(b"MZ" + b"\x00" * 32)
    (pkg / "net.inf").write_text('[Version]\nProviderName="Intel"\nClass=Display\n', encoding="utf-8")
    (pkg / "net.cat").write_bytes(b"\x30\x82\x00\x10catalog")
    (pkg / "drv.sys").write_bytes(b"MZ" + b"\x00" * 32)
    (pkg / "fw.hex").write_text(":100100002146013601214701360121480136012149013601214A013601214B013601214C013601214D013601214E013601214F0136012150013600000001FF\n", encoding="utf-8")
    summary = run_scan(source, tmp_path / "out", enable_ai=False)
    out = tmp_path / "out"
    package_report = (out / "driver_packages.md").read_text(encoding="utf-8")
    assert "Pkg" in package_report
    assert "Intel" in package_report
    import json as _json

    data = _json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert data.get("driver_packages", 0) >= 1
    with Database(summary.database) as db:
        for name in ("drv.sys", "fw.hex", "net.cat", "Setup.exe"):
            rec = db.get_file(str(source / "Pkg" / ("Win32/" + name if name != "Setup.exe" else name)))
            assert rec is not None, name
            assert rec.list_ == "2", name


def test_autorun_inf_next_to_a_dll_is_not_a_driver_package():
    """A copied wedding DVD or game CD: autorun.inf + player DLL, user videos and notes."""
    files = [
        _file("Wesele2005/autorun.inf", content_sample="[autorun]\nopen=player.exe\n"),
        _file("Wesele2005/player.exe", magic_type="pe"),
        _file("Wesele2005/player.dll", magic_type="pe"),
        _file("Wesele2005/VIDEO_TS/VTS_01_1.VOB"),
        _file("Wesele2005/film_slubny.mpg"),
        _file("Wesele2005/goscie.txt"),
        _file("Tools/setup/ieuinit.inf", content_sample="[Version]\nSignature=$CHICAGO$\nAdvancedINF=2.5\n"),
        _file("Tools/setup/helper.dll", magic_type="pe"),
        _file("Tools/setup/notes.txt"),
    ]
    decide_all(files, _ctx())
    for rec in files:
        assert rec.list_ != "2", rec.rel_path
        assert not rec.evidence.get("driver_package"), rec.rel_path


def test_driver_package_never_overrides_a_model_keep():
    files = _driver_pkg(**{"Custom/save.dat": {}})
    save = next(rec for rec in files if rec.name == "save.dat")
    save.ai = _ai_result(verdict="KEEP", category="game_save", origin_assessment="probably_user_document")
    decide_all(files, _ctx())
    assert save.list_ == "1"
    assert not save.evidence.get("driver_package")


def test_driver_package_under_a_relocated_business_onedrive_stays_off_list_2():
    files = _driver_pkg("OneDrive - Contoso/Drivers/x")
    decide_all(files, _ctx())
    assert all(rec.list_ != "2" for rec in files)


def test_origin_alone_does_not_flip_user_content_to_delete():
    rec = _file("Program Files/OldGame/save/slot1.sav")
    rec.ai = _ai_result(verdict="REVIEW", confidence=0.92, category="game_save", origin_assessment="probably_system")
    decide_all([rec], _ctx())
    assert rec.list_ == "1"
    assert rec.verdict == "REVIEW"


def test_old_file_copied_onto_the_partition_is_still_very_old():
    import time as _time

    now = _time.time()
    rec = _file("Program Files/Foo/misc.bin", mtime=now - 22 * 365.25 * 86400, ctime=now - 365.25 * 86400)
    rec.ai = _ai_result(verdict="DELETE", confidence=0.97, category="cache", origin_assessment="probably_cache")
    decide_all([rec], _ctx())
    assert rec.list_ == "1"
    assert any("older than" in reason for reason in rec.reasons)


def test_unfinished_pass_1_result_is_held_for_review():
    """Pass 2 never ran (endpoint failed, then a --no-ai rerun): no List 2 on pass 1 alone."""
    rec = _file("Tools/stare_notatki.txt", mtime=1700000000.0, ctime=1700000000.0)
    rec.ai = _ai_result(verdict="DELETE", confidence=0.92, category="cache", origin_assessment="probably_cache")
    rec.ai["complete"] = False
    decide_all([rec], _ctx())
    assert rec.list_ == "1"
    assert rec.verdict == "REVIEW"
    assert rec.subcategory == "REVIEW_UNSCANNED"


def test_cache_image_in_a_protected_area_is_not_automatically_keep():
    rec = _file("Users/Jan/AppData/Local/Microsoft/Windows/INetCache/IE/ABC/logo[1].png", magic_type="png")
    decide_all([rec], _ctx())
    assert rec.pool != "B"
    assert rec.verdict != "KEEP"
    assert rec.list_ != "2"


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


def test_pool_a_files_are_decided_without_the_model():
    from partition_auditor.engine import decided_without_model

    system_log = _file("Windows/System32/catroot2/edb.log", owner_sid="S-1-5-18")
    note = _file("Users/Jan/Desktop/notes.txt")
    skip = decided_without_model([system_log, note], _ctx())
    assert system_log.path in skip
    assert note.path not in skip


def test_model_delete_in_a_user_content_folder_is_held_for_review():
    rec = _file("Trip/raw0001.dat")
    rec.ai = _ai_result(verdict="DELETE", confidence=0.99, category="cache", reasons=["looks like cache"])
    rec.evidence["folder_role"] = {"role": "user_content", "what": "trip photos", "named_unique": False}
    decide_all([rec], _ctx())
    assert rec.list_ == "1"
    assert rec.verdict == "REVIEW"
    assert "safety rules blocked List 2: folder holds user content (trip photos)" in rec.reasons


def test_file_named_unique_by_the_folder_pass_is_held_for_review():
    rec = _file("Games/Heroes3/slot1.dat")
    rec.ai = _ai_result(verdict="DELETE", confidence=0.99, category="cache")
    rec.evidence["folder_role"] = {"role": "reproducible", "what": "installed game", "named_unique": True}
    decide_all([rec], _ctx())
    assert rec.list_ == "1"
    assert any("folder pass named this file unique" in reason for reason in rec.reasons)


def test_reproducible_folder_role_does_not_change_a_list_2_decision():
    rec = _file("Program Files/Foo/misc.bin")
    rec.ai = _ai_result(category="system", origin_assessment="probably_system")
    rec.evidence["folder_role"] = {"role": "reproducible", "what": "installed app", "named_unique": False}
    decide_all([rec], _ctx())
    assert rec.list_ == "2"


def test_build_output_next_to_a_project_file_is_list_2_without_the_model():
    from partition_auditor.engine import decided_without_model

    project = _file("source/repos/Dll1/Dll1/Dll1.vcxproj")
    source = _file("source/repos/Dll1/Dll1/dllmain.cpp")
    pdb = _file("source/repos/Dll1/Dll1/Release/Dll1.pdb")
    obj = _file("source/repos/Dll1/Dll1/Release/dllmain.obj")
    dll = _file("source/repos/Dll1/x64/Release/Dll1.dll", magic_type="pe")
    solution = _file("source/repos/Dll1/Dll1.sln")
    net = _file("Projects/App/bin/Debug/net8.0/App.dll", magic_type="pe")
    csproj = _file("Projects/App/App.csproj")
    photo = _file("Projects/App/bin/Debug/net8.0/logo.png", magic_type="png")
    stray = _file("Projects/Notes/Release/plan.dat")  # no project file next to Release/
    records = [project, source, pdb, obj, dll, solution, net, csproj, photo, stray]
    skip = decided_without_model(records, _ctx())
    decide_all(records, _ctx())
    for rec in (pdb, obj, dll, net):
        assert rec.list_ == "2", rec.reasons
        assert rec.pool == "A"
        assert rec.evidence["rule"] == "build_output"
        assert "build output" in rec.reasons[0]
        assert rec.path in skip
    assert source.list_ == "1"  # the source code itself stays
    assert photo.list_ == "1"  # personal-type files keep the §9.1 override
    assert stray.list_ != "2" and stray.path not in skip


# Facts instead of guesses (owner decision 2026-12-20): a rule proved by the file itself
# is the second proof a protected area asks for, and needs no model answer.


def _fact(rel: str, **evidence):
    rec = _file(rel, mtime=1700000000.0, ctime=1700000000.0)
    rec.evidence.update(evidence)
    return rec


def test_empty_file_has_nothing_to_rescue_even_in_a_protected_area():
    rec = _fact("Users/Jan/Documents/Default.rdp")
    rec.size = 0
    decide_all([rec], _ctx())
    assert rec.list_ == "2"
    assert rec.evidence["rule"] == "empty_file"


def test_empty_file_in_a_project_or_of_a_personal_type_keeps_its_usual_path():
    solution = _fact("Users/Jan/Desktop/App/App.sln")
    repo = _file("Users/Jan/src/tool/.git", is_dir=True)
    in_project = _fact("Users/Jan/Desktop/App/src/placeholder.txt")
    in_repo = _fact("Users/Jan/src/tool/docs/.keep")
    personal = _fact("Users/Jan/Documents/init.py")
    for rec in (in_project, in_repo, personal):
        rec.size = 0
    decide_all([solution, repo, in_project, in_repo, personal], _ctx())
    for rec in (in_project, in_repo, personal):
        assert rec.evidence.get("rule") != "empty_file", rec.rel_path
        assert rec.list_ == "1", rec.rel_path


def test_shortcut_that_only_starts_a_program_is_list_2():
    app = _fact(
        "Users/Jan/Desktop/Obsidian.lnk",
        shortcut={"target": "C:\\Users\\Jan\\AppData\\Local\\Programs\\Obsidian\\Obsidian.exe", "arguments": ""},
    )
    custom = _fact(
        "Users/Jan/Desktop/Q6 start.lnk",
        shortcut={
            "target": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "arguments": "-File D:\\tools\\q6.ps1 -Action start",
        },
    )
    folder = _fact("Users/Jan/Links/Desktop.lnk", shortcut={"target": "C:\\Users\\Jan\\Desktop", "arguments": ""})
    decide_all([app, custom, folder], _ctx())
    assert app.list_ == "2"
    assert app.evidence["rule"] == "app_shortcut"
    assert "Obsidian.exe" in app.reasons[0]
    for rec in (custom, folder):  # the model judges these, with the target in the sample
        assert rec.evidence.get("rule") != "app_shortcut", rec.rel_path
        assert rec.list_ == "1", rec.rel_path


def test_public_certificate_is_list_2_and_one_with_a_private_key_is_keep():
    public = _fact("Users/Jan/Desktop/ProxyRootCA.crt", certificate={"format": "der", "private_key": False})
    secret = _fact("Users/Jan/Desktop/server.crt", certificate={"format": "pem", "private_key": True})
    decide_all([public, secret], _ctx())
    assert public.list_ == "2"
    assert public.evidence["rule"] == "public_certificate"
    assert secret.list_ == "1"
    assert secret.verdict == "KEEP"
    assert secret.subcategory == "KEEP_HIGH_VALUE"


def test_signed_msi_and_msix_are_list_2_candidates_in_a_protected_area():
    valid = {"status": "valid", "code": "0x00000000"}
    msi = _fact("Users/Jan/Desktop/node-x64.msi", authenticode=valid)
    msi.magic_type = "ole"
    msix = _fact("Users/Jan/Desktop/VROC_x64.msix", authenticode=valid)
    msix.magic_type = "zip"
    unsigned = _fact("Users/Jan/Desktop/tool.msi", authenticode={"status": "unsigned", "code": "0x800B0100"})
    unsigned.magic_type = "ole"
    decide_all([msi, msix, unsigned], _ctx())
    assert msi.list_ == "2" and msi.evidence["rule"] == "signed_executable"
    assert msix.list_ == "2" and msix.evidence["rule"] == "signed_executable"
    assert unsigned.list_ == "1" and unsigned.evidence["rule"] == "unsigned_executable"


def test_nuget_package_from_nuget_org_is_list_2_and_an_unsigned_one_stays_review():
    public = _fact("Users/Jan/Downloads/system.memory.4.5.5.nupkg", package={"kind": "nuget", "public": True})
    private = _fact("Users/Jan/Desktop/Intel.RST.MW.1.0.0.25.nupkg", package={"kind": "nuget", "public": False})
    # A confident model DELETE in a reproducible folder must not outvote the missing signature.
    private.ai = _ai_result(verdict="DELETE", confidence=0.99, category="download", origin_assessment="probably_download")
    private.evidence["folder_role"] = {"role": "reproducible", "what": "downloads", "named_unique": False}
    decide_all([public, private], _ctx())
    assert public.list_ == "2"
    assert public.evidence["rule"] == "public_package"
    assert private.list_ == "1"
    assert private.evidence["rule"] == "private_package"
    assert "nuget.org" in private.reasons[0]


def test_jenkins_plugin_from_the_jenkins_project_is_list_2():
    public = _fact(
        "Users/Jan/Desktop/bouncycastle-api.hpi",
        package={
            "kind": "jenkins",
            "public": True,
            "url": "https://github.com/jenkinsci/bouncycastle-api-plugin",
            "name": "bouncycastle-api",
            "version": "2.30.1",
        },
    )
    unknown = _fact("Users/Jan/Downloads/jfrog.hpi", package={"kind": "jenkins", "public": False, "name": "jfrog"})
    decide_all([public, unknown], _ctx())
    assert public.list_ == "2"
    assert public.evidence["rule"] == "public_package"
    assert unknown.evidence["rule"] == "pool_c"  # no proof either way: the model decides


def test_fact_rule_is_not_held_back_by_model_doubts():
    rec = _fact("Users/Jan/Desktop/root.cer", certificate={"format": "der", "private_key": False})
    rec.ai = _ai_result(verdict="REVIEW", confidence=0.45, uncertainties=["subject unknown"])
    decide_all([rec], _ctx())
    assert rec.list_ == "2"


def test_fact_rules_never_wait_for_the_model():
    from partition_auditor.engine import decided_without_model

    empty = _fact("Users/Jan/Documents/Default.rdp")
    empty.size = 0
    cert = _fact("Users/Jan/Desktop/root.cer", certificate={"format": "pem", "private_key": False})
    link = _fact("Users/Jan/Desktop/App.lnk", shortcut={"target": "C:\\Program Files\\App\\app.exe", "arguments": ""})
    package = _fact("Users/Jan/Downloads/system.memory.nupkg", package={"kind": "nuget", "public": True})
    internal = _fact("Users/Jan/Desktop/Intel.RST.MW.nupkg", package={"kind": "nuget", "public": False})
    other = _fact("Users/Jan/Desktop/notes.txt")
    skip = decided_without_model([empty, cert, link, package, internal, other], _ctx())
    assert skip == {rec.path for rec in (empty, cert, link, package, internal)}


def _copy(rel: str, *, sha: str = "aa", verdict: str | None = "KEEP", **kwargs):
    rec = _file(rel, quick_hash="q-" + sha, sha256=sha * 32, mtime=1700000000.0, ctime=1700000000.0, **kwargs)
    if verdict:
        rec.ai = _ai_result(verdict=verdict, confidence=0.99, category="document", origin_assessment="user_created")
    return rec


def test_exact_copies_keep_one_and_send_the_rest_to_list_2():
    kept = _copy("Users/Jan/Documents/plan.md")
    desk = _copy("Users/Jan/Desktop/plan.md")
    numbered = _copy("Users/Jan/Documents/plan (1).md")
    decide_all([desk, numbered, kept], _ctx())
    assert kept.list_ == "1" and kept.verdict == "KEEP"
    for rec in (desk, numbered):
        assert rec.list_ == "2", rec.rel_path
        assert rec.evidence["rule"] == "exact_duplicate", rec.rel_path
        assert rec.dup_of == kept.path, rec.rel_path
        assert "SHA-256" in rec.reasons[0], rec.rel_path
    assert any("2 identical copies" in reason for reason in kept.reasons)


def test_exact_copy_of_a_personal_file_goes_to_list_2_and_the_original_stays():
    photo = _copy("Users/Jan/Pictures/2019/morze.jpg", verdict=None, magic_type="jpeg")
    again = _copy("Users/Jan/Desktop/morze.jpg", verdict=None, magic_type="jpeg")
    decide_all([again, photo], _ctx())
    assert photo.list_ == "1" and photo.verdict == "KEEP"
    assert again.list_ == "2"
    assert again.evidence["rule"] == "exact_duplicate"


def test_same_quick_hash_but_a_different_sha256_is_not_a_copy():
    one = _copy("Users/Jan/Documents/a.md", sha="aa")
    two = _copy("Users/Jan/Documents/b.md", sha="bb")
    two.quick_hash = one.quick_hash
    decide_all([one, two], _ctx())
    assert one.dup_of is None and two.dup_of is None
    assert one.verdict == two.verdict == "KEEP"


def test_copies_inside_projects_stay_where_they_are():
    solution = _file("Users/Jan/Desktop/App/App.sln")
    repo = _file("Users/Jan/src/tool/.git", is_dir=True)
    in_app = _copy("Users/Jan/Desktop/App/LICENSE.txt")
    in_repo = _copy("Users/Jan/src/tool/LICENSE.txt")
    loose = _copy("Users/Jan/Documents/LICENSE.txt")
    decide_all([solution, repo, in_app, in_repo, loose], _ctx())
    assert in_app.list_ == "1" and in_app.verdict == "KEEP"
    assert in_repo.list_ == "1" and in_repo.verdict == "KEEP"
    assert loose.list_ == "2"
    assert loose.evidence["rule"] == "exact_duplicate"


def test_empty_files_are_not_copies_of_each_other():
    one = _file("Users/Jan/Documents/a.log", quick_hash="empty", sha256="e" * 64)
    two = _file("Users/Jan/Intel/Logs/b.log", quick_hash="empty", sha256="e" * 64)
    one.size = two.size = 0
    decide_all([one, two], _ctx())
    assert one.dup_of is None and two.dup_of is None
    assert one.evidence["rule"] == two.evidence["rule"] == "empty_file"


def test_verified_copy_from_a_7z_with_a_top_folder_reaches_list_2_in_a_protected_area():
    # "Extract here" on logs/run.7z, whose members sit under run/, gives logs/run/...
    archive = _file("Users/Jan/Desktop/logs/run.7z", magic_type="sevenzip")
    archive.evidence["archive_sizes"] = {"run/trace.etl": 10, "run/notes.txt": 10}
    archive.evidence["archive_crcs"] = {"run/trace.etl": 1, "run/notes.txt": 2}
    trace = _fact("Users/Jan/Desktop/logs/run/trace.etl", archive_crc32="match")
    trace.ai = _ai_result(verdict="REVIEW", confidence=0.76, category="unknown", uncertainties=["trace contents"])
    edited = _fact("Users/Jan/Desktop/logs/run/notes.txt", archive_crc32="mismatch")
    decide_all([archive, trace, edited], _ctx())
    assert trace.list_ == "2"
    assert trace.evidence["rule"] == "archive_copy"
    assert "CRC32" in trace.reasons[0]
    assert edited.evidence.get("rule") != "archive_copy"
    assert archive.list_ == "1"


def test_scan_proves_copies_by_sha256_and_crc32_without_touching_the_source(tmp_path: Path):
    import os
    import zipfile

    source = tmp_path / "part"
    docs = source / "Users" / "Jan" / "Documents"
    desk = source / "Users" / "Jan" / "Desktop"
    docs.mkdir(parents=True)
    desk.mkdir(parents=True)
    # Above 256 KiB the quick hash reads only three 64 KiB windows: a byte changed at
    # 100 000 keeps the quick hash but not the SHA-256.
    payload = os.urandom(300_000)
    edited = bytearray(payload)
    edited[100_000] ^= 0xFF
    (docs / "plan.bin").write_bytes(payload)
    (desk / "plan.bin").write_bytes(payload)
    (desk / "plan-edited.bin").write_bytes(bytes(edited))
    (docs / "alone.bin").write_bytes(os.urandom(1000))
    with zipfile.ZipFile(desk / "pack.zip", "w") as archive:
        archive.writestr("pack/tool.cfg", "level=1\n")
        archive.writestr("pack/other.cfg", "level=2\n")
    (desk / "pack").mkdir()
    (desk / "pack" / "tool.cfg").write_bytes(b"level=1\n")
    (desk / "pack" / "other.cfg").write_bytes(b"level=9\n")  # same size, changed
    before = content_snapshot(source)
    summary = run_scan(source, tmp_path / "out", enable_ai=False)
    assert content_snapshot(source) == before
    with Database(summary.database) as db:
        rec = {r.rel_path: r for r in db.iter_files() if not r.is_dir}
    original, copy, changed = (rec[f"Users/Jan/{p}"] for p in ("Documents/plan.bin", "Desktop/plan.bin", "Desktop/plan-edited.bin"))
    assert original.quick_hash == copy.quick_hash == changed.quick_hash
    assert original.sha256 == copy.sha256 != changed.sha256
    assert rec["Users/Jan/Documents/alone.bin"].sha256 is None  # no twin, not read again
    assert copy.list_ == "2" and copy.evidence["rule"] == "exact_duplicate"
    assert original.list_ == "1" and changed.list_ == "1" and changed.dup_of is None
    tool, other = rec["Users/Jan/Desktop/pack/tool.cfg"], rec["Users/Jan/Desktop/pack/other.cfg"]
    assert tool.evidence["archive_crc32"] == "match"
    assert tool.list_ == "2" and tool.evidence["rule"] == "archive_copy"
    assert other.evidence["archive_crc32"] == "mismatch"
    assert other.evidence.get("rule") != "archive_copy"
    assert rec["Users/Jan/Desktop/pack.zip"].list_ == "1"


def test_kept_copy_note_counts_only_copies_that_reached_list_2():
    first = _copy("Users/Jan/Documents/umowa.doc", verdict=None, magic_type="ole")
    second = _copy("Users/Jan/Desktop/umowa.doc", verdict=None, magic_type="ole")
    decide_all([first, second], _ctx())
    assert second.list_ == "1"  # a .doc stays on manual review, even as a copy
    assert not any(reason.startswith("kept copy") for reason in first.reasons + second.reasons)


def test_archive_says_it_holds_the_unpacked_copies_on_list_2():
    archive = _file("Users/Jan/Desktop/logs/run.7z", magic_type="sevenzip")
    archive.evidence["archive_sizes"] = {"run/trace.etl": 10, "run/notes.txt": 10}
    trace = _fact("Users/Jan/Desktop/logs/run/trace.etl", archive_crc32="match")
    notes = _fact("Users/Jan/Desktop/logs/run/notes.txt", archive_crc32="match")
    decide_all([archive, trace, notes], _ctx())
    assert trace.list_ == notes.list_ == "2"
    assert archive.list_ == "1"
    assert any("2 unpacked files" in reason for reason in archive.reasons)


def _ai_delete(rel: str, confidence: float = 0.99, **kwargs) -> FileRecord:
    """A record that would reach List 2 on the model's word alone."""
    rec = _file(rel, **kwargs)
    rec.ai = _ai_result(verdict="DELETE", confidence=confidence, category="system", origin_assessment="probably_system")
    return rec


def test_never_delete_folder_blocks_even_a_confident_model():
    rec = _ai_delete("Users/Jan/AppData/Roaming/Signal/cache.bin", confidence=0.99)
    rec.evidence["folder_role"] = {"role": "reproducible", "what": "", "named_unique": False}
    decide_all([rec], _ctx())
    assert rec.list_ == "1"
    assert "never-delete folder" in rec.evidence["safety_blockers"]


def test_every_never_delete_extension_is_loaded():
    rules = load_rules()
    assert {"kdbx", "pst", "doc", "7z"} <= rules.never_delete_exts
