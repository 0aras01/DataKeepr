"""Read-only content extraction (FINAL_PLAN.md §7)."""

import io
import tarfile
import zipfile
from pathlib import Path

from partition_auditor.content import (
    classify_archive_members,
    extract_file,
    guess_language,
    profile_kind,
    unsafe_archive_name,
)
from partition_auditor.controller import run_scan
from partition_auditor.db import Database
from partition_auditor.scanner import open_read_only
from tests.fs_snapshot import content_snapshot, metadata_snapshot


def _pdf(text: str) -> bytes:
    stream = f"BT /F1 12 Tf 72 100 Td ({text}) Tj ET".encode("latin-1")

    def obj(number: int, body: bytes) -> bytes:
        return f"{number} 0 obj\n".encode() + body + b"\nendobj\n"

    parts = [
        obj(1, b"<< /Type /Catalog /Pages 2 0 R >>"),
        obj(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        obj(
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        ),
        obj(4, b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream"),
        obj(5, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"),
    ]
    header = b"%PDF-1.4\n"
    offsets = [0]
    buf = bytearray(header)
    for part in parts:
        offsets.append(len(buf))
        buf += part
    xref_at = len(buf)
    buf += f"xref\n0 {len(offsets)}\n".encode() + b"0000000000 65535 f \n"
    for offset in offsets[1:]:
        buf += f"{offset:010d} 00000 n \n".encode()
    buf += f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n".encode()
    return bytes(buf)


def _docx(text: str, title: str = "Umowa") -> bytes:
    document = (
        "<?xml version='1.0' encoding='UTF-8'?>"
        "<w:document xmlns:w='http://schemas.openxmlformats.org/wordprocessingml/2006/main'>"
        f"<w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>"
    )
    core = (
        "<?xml version='1.0' encoding='UTF-8'?>"
        "<cp:coreProperties xmlns:cp='http://schemas.openxmlformats.org/package/2006/metadata/core-properties' "
        "xmlns:dc='http://purl.org/dc/elements/1.1/'>"
        f"<dc:title>{title}</dc:title><dc:creator>Jan</dc:creator></cp:coreProperties>"
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("word/document.xml", document)
        archive.writestr("docProps/core.xml", core)
    return buffer.getvalue()


def test_language_hint_detects_polish_diacritics():
    assert guess_language("Umowa o świadczenie") == "pl"
    assert guess_language("Service contract") == "en"


def test_archive_limits_stop_before_a_bomb_and_flag_traversal():
    assert unsafe_archive_name("../etc/passwd") is True
    assert unsafe_archive_name("docs/a.txt") is False
    names = [(f"f{i}.txt", 10) for i in range(250)]
    listed, status, warnings = classify_archive_members(names)
    assert len(listed) == 200
    assert status == "partial"
    assert warnings
    listed, status, warnings = classify_archive_members([("big.bin", 10**15)])
    assert status == "partial"
    assert listed == []
    listed, status, _warnings = classify_archive_members([("../secret", 4), ("ok.txt", 4)])
    assert status == "partial"
    assert "ok.txt" in listed


def test_plain_text_pdf_docx_and_image_metadata(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    (source / "notatka.txt").write_text("Umowa o świadczenie usług " + ("x" * 3000), encoding="utf-8")
    (source / "umowa.pdf").write_bytes(_pdf("Umowa"))
    (source / "umowa.docx").write_bytes(_docx("Punkt pierwszy"))
    from PIL import Image

    image = Image.new("RGB", (4, 4), "white")
    exif = Image.Exif()
    exif[0x010F] = "Canon"
    exif[0x0110] = "EOS"
    image.save(source / "foto.jpg", exif=exif)
    from mutagen.id3 import ID3, TIT2, TPE1

    tags = ID3()
    tags.add(TIT2(encoding=3, text="Wakacje"))
    tags.add(TPE1(encoding=3, text="Zespol"))
    tags.save(source / "song.mp3")

    note = extract_file(str(source / "notatka.txt"), rel_path="notatka.txt", ext="txt", magic=None, size=4000)
    assert note.status == "partial"
    assert note.language == "pl"
    assert note.sample is not None and len(note.sample) <= 2048

    pdf = extract_file(str(source / "umowa.pdf"), rel_path="umowa.pdf", ext="pdf", magic="pdf", size=1000)
    assert pdf.status == "full"
    assert pdf.sample is not None and "Umowa" in pdf.sample

    doc = extract_file(str(source / "umowa.docx"), rel_path="umowa.docx", ext="docx", magic="zip", size=1000)
    assert doc.status == "full"
    assert doc.sample is not None and "Punkt pierwszy" in doc.sample
    assert doc.evidence["title"] == "Umowa"
    assert doc.evidence["author"] == "Jan"

    photo = extract_file(
        str(source / "foto.jpg"),
        rel_path="foto.jpg",
        ext="jpg",
        magic="jpeg",
        size=1000,
        ocr_runner=lambda _image: "skan faktury",
    )
    assert photo.evidence["camera_make"] == "Canon"
    assert photo.sample is not None and "skan faktury" in photo.sample

    song = extract_file(str(source / "song.mp3"), rel_path="song.mp3", ext="mp3", magic="mp3_id3", size=1000)
    assert song.status == "metadata_only"
    assert song.evidence["title"] == "Wakacje"
    assert "Zespol" in (song.summary or "")


def test_zip_is_listed_and_not_unpacked(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    archive_path = source / "docs.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("a.txt", "hello")
        archive.writestr("../outside.txt", "nope")
    before = content_snapshot(source)
    result = extract_file(
        str(archive_path), rel_path="docs.zip", ext="zip", magic="zip", size=archive_path.stat().st_size
    )
    assert "a.txt" in (result.sample or "")
    assert result.status == "partial"
    assert result.evidence["archive_sizes"]["a.txt"] == 5
    assert content_snapshot(source) == before
    assert not (source / "a.txt").exists()
    assert not (tmp_path / "outside.txt").exists()


def test_dll_signature_is_checked_like_an_exe():
    from partition_auditor.content import _should_check_signature
    from partition_auditor.models import make_record

    for name in ("tool.exe", "lib.dll"):
        rec = make_record(path="D:/Tools/" + name, rel_path="Tools/" + name, name=name, ext=name[-3:], magic_type="pe")
        assert _should_check_signature(rec), name


def test_broken_pdf_is_a_visible_failure(tmp_path: Path):
    path = tmp_path / "bad.pdf"
    path.write_bytes(b"%PDF-1.4\nthis is not a pdf")
    result = extract_file(str(path), rel_path="bad.pdf", ext="pdf", magic="pdf", size=path.stat().st_size)
    assert result.status == "failed"
    assert result.evidence["extraction_error"]


def test_missing_tesseract_and_ffprobe_do_not_fail_the_file(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("partition_auditor.content.shutil.which", lambda _name: None)
    image = tmp_path / "plain.jpg"
    from PIL import Image

    Image.new("RGB", (2, 2), "blue").save(image)
    photo = extract_file(str(image), rel_path="plain.jpg", ext="jpg", magic="jpeg", size=100)
    assert photo.status == "metadata_only"
    assert photo.evidence["ocr"] == "tesseract unavailable"
    video = extract_file(str(image), rel_path="clip.mp4", ext="mp4", magic="mp4", size=100)
    assert video.status == "metadata_only"
    assert video.evidence["ffprobe"] == "unavailable"


def test_ffprobe_runner_records_format_without_spawning(tmp_path: Path):
    path = tmp_path / "clip.mp4"
    path.write_bytes(b"\x00\x00\x00\x18ftyp")

    def runner(_path: str) -> dict:
        return {"format": {"format_name": "mov,mp4", "duration": "3.5"}, "streams": [{"codec_name": "h264"}]}

    result = extract_file(str(path), rel_path="clip.mp4", ext="mp4", magic="mp4", size=8, ffprobe_runner=runner)
    assert result.evidence["video_format"] == "mov,mp4"
    assert result.evidence["codecs"] == ["h264"]


def test_profiles_and_sqlite_tables(tmp_path: Path):
    assert (
        profile_kind("Users/Jan/AppData/Roaming/Thunderbird/Profiles/abc/prefs.js", "js", None) == "thunderbird_profile"
    )
    assert profile_kind("Users/Jan/Pictures/catalog.lrcat", "lrcat", None) == "lightroom_catalog"
    database = tmp_path / "notes.sqlite"
    import sqlite3

    conn = sqlite3.connect(database)
    conn.execute("CREATE TABLE entries (id INTEGER)")
    conn.commit()
    conn.close()
    before = metadata_snapshot(tmp_path)
    result = extract_file(
        str(database), rel_path="notes.sqlite", ext="sqlite", magic="sqlite", size=database.stat().st_size
    )
    assert result.evidence["profile_kind"] == "sqlite_database"
    assert "entries" in result.evidence["sqlite_tables"]
    assert metadata_snapshot(tmp_path) == before


def test_scan_writes_extraction_report_without_touching_the_source(tmp_path: Path):
    source = tmp_path / "part"
    source.mkdir()
    (source / "list.txt").write_text("hello list", encoding="utf-8")
    with tarfile.open(source / "bundle.tar", "w") as archive:
        info = tarfile.TarInfo("inside.txt")
        payload = b"inside"
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
    before_meta = metadata_snapshot(source)
    before_content = content_snapshot(source)
    summary = run_scan(source, tmp_path / "audit")
    assert metadata_snapshot(source) == before_meta
    assert content_snapshot(source) == before_content
    report = (tmp_path / "audit" / "extraction.md").read_text(encoding="utf-8")
    assert "Failures and partial extracts" in report
    with Database(summary.database) as db:
        text = db.get_file(str(source / "list.txt"))
        assert text is not None
        assert text.extraction_status == "full"
        assert text.content_sample == "hello list"
        bundled = db.get_file(str(source / "bundle.tar"))
        assert bundled is not None
        assert "inside.txt" in (bundled.content_sample or "")


def test_driver_inf_is_extracted_as_text(tmp_path: Path):
    inf = tmp_path / "net.inf"
    inf.write_text('[Version]\nProviderName="Intel"\nClass=Display\n', encoding="utf-8")
    result = extract_file(str(inf), rel_path="net.inf", ext="inf", magic=None, size=inf.stat().st_size)
    assert result.status == "full"
    assert "ProviderName" in (result.sample or "")


def test_utf16_bom_text_is_extracted(tmp_path: Path):
    inf = tmp_path / "net.inf"
    inf.write_bytes('[Version]\nProvider=Broadcom\n'.encode("utf-16"))  # BOM + UTF-16LE
    result = extract_file(str(inf), rel_path="net.inf", ext="inf", magic=None, size=inf.stat().st_size)
    assert result.status == "full"
    assert "Provider=Broadcom" in (result.sample or "")


def test_second_pass_does_not_reopen_extracted_files(tmp_path: Path):
    from partition_auditor.content import enrich_content

    source = tmp_path / "part"
    source.mkdir()
    (source / "a.txt").write_text("alpha", encoding="utf-8")
    output = tmp_path / "audit"
    opened: list[str] = []

    def opener(path: str):
        opened.append(Path(path).name)
        return open_read_only(path)

    run_scan(source, output, open_binary=opener)
    opened.clear()
    with Database(output / "database" / "file_audit.sqlite") as db:
        enrich_content(db, output, opener=opener)
    assert opened == []


def _lnk(target: str, *, arguments: str = "", workdir: str = "") -> bytes:
    """A minimal MS-SHLLINK file: header, LinkInfo with a local base path, Unicode strings."""
    import struct
    import uuid

    flags = 0x02 | 0x80  # HasLinkInfo | IsUnicode
    strings = b""
    for bit, text in ((0x10, workdir), (0x20, arguments)):  # StringData order: WORKING_DIR, ARGUMENTS
        if text:
            flags |= bit
            strings += struct.pack("<H", len(text)) + text.encode("utf-16-le")
    clsid = uuid.UUID("00021401-0000-0000-c000-000000000046").bytes_le
    header = struct.pack("<I16sIIQQQIIIHHII", 0x4C, clsid, flags, 0x20, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0)
    volume = struct.pack("<IIII", 0x11, 3, 0, 0x10) + b"\0"
    base = target.encode("ascii") + b"\0"
    body = volume + base + b"\0"
    info = struct.pack("<IIIIIII", 0x1C + len(body), 0x1C, 1, 0x1C, 0x1C + len(volume), 0, 0x1C + len(volume) + len(base))
    return header + info + body + strings


def test_shortcut_target_and_arguments_are_read(tmp_path: Path):
    path = tmp_path / "start.lnk"
    path.write_bytes(_lnk("C:\\Windows\\System32\\cmd.exe", arguments="/c run.bat", workdir="D:\\tools"))
    result = extract_file(str(path), rel_path="start.lnk", ext="lnk", magic=None, size=path.stat().st_size)
    shortcut = result.evidence["shortcut"]
    assert shortcut["target"] == "C:\\Windows\\System32\\cmd.exe"
    assert shortcut["arguments"] == "/c run.bat"
    assert shortcut["working_dir"] == "D:\\tools"
    assert "cmd.exe" in (result.sample or "") and "/c run.bat" in (result.sample or "")


def test_internet_shortcut_url_is_read(tmp_path: Path):
    path = tmp_path / "UI.url"
    path.write_bytes(b"[InternetShortcut]\r\nURL=http://10.0.0.5:8099/\r\nIconIndex=0\r\n")
    result = extract_file(str(path), rel_path="UI.url", ext="url", magic=None, size=path.stat().st_size)
    assert result.evidence["shortcut"] == {"url": "http://10.0.0.5:8099/"}
    assert "http://10.0.0.5:8099/" in (result.sample or "")


def test_certificate_says_whether_it_holds_a_private_key(tmp_path: Path):
    pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    key = "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n"
    cases = {
        "root.cer": (pem.encode(), {"format": "pem", "private_key": False}),
        "server.crt": ((pem + key).encode(), {"format": "pem", "private_key": True}),
        "proxy.crt": (b"\x30\x82\x05\x7f\x30\x82\x03\x67" + b"\0" * 32, {"format": "der", "private_key": False}),
    }
    for name, (data, expected) in cases.items():
        path = tmp_path / name
        path.write_bytes(data)
        result = extract_file(str(path), rel_path=name, ext=name.rsplit(".", 1)[1], magic=None, size=len(data))
        assert result.evidence.get("certificate") == expected, name
    junk = tmp_path / "junk.cer"
    junk.write_bytes(b"hello")
    assert "certificate" not in extract_file(str(junk), rel_path="junk.cer", ext="cer", magic=None, size=5).evidence


def test_nuget_package_reports_the_nuget_org_repository_signature(tmp_path: Path):
    signed = tmp_path / "system.memory.4.5.5.nupkg"
    with zipfile.ZipFile(signed, "w") as archive:
        archive.writestr("system.memory.nuspec", "<package/>")
        archive.writestr(".signature.p7s", b"0\x82\x01\x00...CN=NuGet.org Repository by Microsoft...")
    local = tmp_path / "Intel.RST.MW.1.0.0.25.nupkg"
    with zipfile.ZipFile(local, "w") as archive:
        archive.writestr("Intel.RST.MW.nuspec", "<package/>")
    for path, public in ((signed, True), (local, False)):
        result = extract_file(str(path), rel_path=path.name, ext="nupkg", magic="zip", size=path.stat().st_size)
        assert result.evidence["package"] == {"kind": "nuget", "public": public}, path.name


def test_jenkins_plugin_manifest_url_marks_it_public(tmp_path: Path):
    def plugin(name: str, url: str) -> Path:
        path = tmp_path / f"{name}.hpi"
        manifest = f"Manifest-Version: 1.0\r\nShort-Name: {name}\r\n{url}Plugin-Version: 1.0\r\n"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("META-INF/MANIFEST.MF", manifest)
        return path

    # Manifest lines longer than 72 bytes continue on the next line after one space.
    public = plugin("prism-api", "Url: https://github.com/jenkinsci/prism-api-plugin-with-a-name-long-enough-to-wr\r\n ap\r\n")
    internal = plugin("team-tool", "Url: https://git.example.corp/team/tool\r\n")
    bare = plugin("jfrog", "")
    expected = {
        public: (True, "https://github.com/jenkinsci/prism-api-plugin-with-a-name-long-enough-to-wrap"),
        internal: (False, "https://git.example.corp/team/tool"),
        bare: (False, ""),
    }
    for path, (is_public, url) in expected.items():
        result = extract_file(str(path), rel_path=path.name, ext="hpi", magic="zip", size=path.stat().st_size)
        package = result.evidence["package"]
        assert (package["kind"], package["public"], package["url"]) == ("jenkins", is_public, url), path.name
        assert package["name"] == path.stem


_7Z_LISTING = """Path = run
Size = 0
Packed Size = 0
Attributes = DA
CRC = 

Path = run\\trace.etl
Size = 83533824
Packed Size = 3158574
Attributes = A
CRC = E798D323

Path = run\\notes.txt
Size = 959
Attributes = A
CRC = DD00E8A3
"""


def test_7z_is_listed_with_7zip_and_still_needs_a_person(tmp_path: Path):
    path = tmp_path / "run.7z"
    path.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\0" * 26)
    seen = []

    def runner(archive_path: str) -> str:
        seen.append(archive_path)
        return _7Z_LISTING

    result = extract_file(
        str(path), rel_path="logs/run.7z", ext="7z", magic="sevenzip", size=32, sevenzip_runner=runner
    )
    assert seen == [str(path)]
    assert result.evidence["archive_sizes"] == {"run/trace.etl": 83533824, "run/notes.txt": 959}
    assert result.evidence["archive_crcs"] == {"run/trace.etl": 0xE798D323, "run/notes.txt": 0xDD00E8A3}
    assert result.evidence["manual_review"] is True
    assert "run/notes.txt" in (result.sample or "")


def test_7z_without_7zip_stays_unopened(tmp_path: Path):
    path = tmp_path / "run.7z"
    path.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\0" * 26)
    result = extract_file(
        str(path), rel_path="run.7z", ext="7z", magic="sevenzip", size=32, sevenzip_runner=lambda _path: None
    )
    assert "archive_sizes" not in result.evidence
    assert result.evidence["manual_review"] is True
    assert result.status == "metadata_only"


def test_zip_records_member_crcs(tmp_path: Path):
    import zlib

    path = tmp_path / "pack.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("pack/a.txt", "hello")
    result = extract_file(str(path), rel_path="pack.zip", ext="zip", magic="zip", size=path.stat().st_size)
    assert result.evidence["archive_crcs"] == {"pack/a.txt": zlib.crc32(b"hello")}


def test_msi_and_msix_signatures_are_checked():
    from partition_auditor.content import _should_check_signature
    from partition_auditor.models import make_record

    for name, magic in (("node.msi", "ole"), ("VROC.msix", "zip"), ("app.appx", "zip")):
        rec = make_record(
            path="D:/Setup/" + name, rel_path="Setup/" + name, name=name, ext=name.rsplit(".", 1)[1], magic_type=magic
        )
        assert _should_check_signature(rec), name
    fake = make_record(path="D:/Setup/fake.msi", rel_path="Setup/fake.msi", name="fake.msi", ext="msi", magic_type="zip")
    assert not _should_check_signature(fake)


def test_pdf_text_skips_the_slow_text_box_grouping(monkeypatch):
    # pdfminer's hierarchical grouping is quadratic in text boxes: 41.5 s of a 44 s content pass on 9 real PDFs.
    from pdfminer.layout import LTLayoutContainer

    from partition_auditor import content as content_module

    def grouping(self, *args, **kwargs):
        raise AssertionError("group_textboxes ran")

    monkeypatch.setattr(LTLayoutContainer, "group_textboxes", grouping)
    result = content_module._pdf(_pdf("Umowa najmu lokalu"), {})
    assert result.status == "full"
    assert "Umowa najmu lokalu" in result.sample
