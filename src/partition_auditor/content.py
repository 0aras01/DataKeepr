"""Read-only content and metadata extraction (FINAL_PLAN.md §7, §4.1 modules 6 and 7).

Files are opened only for reading. Archives are listed, never extracted. Nothing is
written beside the source. OCR and ffprobe run only when those programs are installed;
otherwise the file is still recorded and the report says the tool was absent.
"""

from __future__ import annotations

import gzip
import io
import shutil
import sqlite3
import subprocess
import tarfile
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO
from xml.etree import ElementTree as ET

from .authenticode import authenticode_status
from .manual_review import MANUAL_REVIEW_REASON, is_manual_review
from .readonly_io import connect_immutable
from .scanner import open_read_only
from .walk_policy import default_walk_policy, under_meta_only_dir

SAMPLE_CHARS = 2048
MAX_PDF_PAGES = 5
MAX_ARCHIVE_ENTRIES = 200
MAX_DECLARED_UNCOMPRESSED = 64 * 1024 * 1024
MAX_MEMBER_BYTES = 2 * 1024 * 1024
MAX_GZIP_BYTES = 64 * 1024
MAX_PARSE_BYTES = 32 * 1024 * 1024

_TEXT_EXT = {
    "txt",
    "md",
    "csv",
    "json",
    "xml",
    "html",
    "htm",
    "log",
    "ini",
    "cfg",
    "conf",
    "yaml",
    "yml",
    "toml",
    "nfo",
    "inf",
}
_OFFICE_EXT = {"docx", "xlsx", "pptx", "odt", "ods", "odp"}
_IMAGE_EXT = {"jpg", "jpeg", "png", "gif", "tif", "tiff", "webp"}
_AUDIO_EXT = {"mp3"}
_VIDEO_EXT = {"mp4", "mov", "mkv", "avi", "wmv"}
_SKIP_MAGIC = {"pe", "elf"}
_UNREAD = {"UNSCANNED_ACCESS_DENIED", "UNSCANNED_READ_ERROR", "UNSCANNED_REPARSE_POINT", "UNSCANNED_UNSUPPORTED"}

_W_T = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}t"
_A_T = "{http://schemas.openxmlformats.org/drawingml/2006/main}t"
_OD_P = "{urn:oasis:names:tc:opendocument:xmlns:text:1.0}p"
_DC = "{http://purl.org/dc/elements/1.1/}"


@dataclass
class Extraction:
    status: str
    sample: str | None = None
    summary: str | None = None
    language: str | None = None
    evidence: dict = field(default_factory=dict)


def profile_kind(rel_path: str, ext: str, magic: str | None) -> str | None:
    """Recognise application profiles and databases by path, extension or signature."""
    folded = rel_path.replace("\\", "/").casefold()
    if "appdata/roaming/thunderbird" in folded:
        return "thunderbird_profile"
    if "appdata/roaming/mozilla/firefox/profiles" in folded or "appdata/roaming/mozilla/firefox" in folded:
        return "firefox_profile"
    if any(part in folded for part in ("telegram", "discord", "whatsapp", "signal")):
        return "chat_profile"
    if ext == "lrcat":
        return "lightroom_catalog"
    if ext in {"pst", "ost", "mbox", "eml", "msg"}:
        return "mail_store"
    if magic == "sqlite" or ext in {"sqlite", "sqlite3", "db"}:
        return "sqlite_database"
    return None


def unsafe_archive_name(name: str) -> bool:
    """True when a member name would leave the archive if it were extracted."""
    normalised = name.replace("\\", "/")
    if normalised.startswith(("/", "//")):
        return True
    if len(normalised) >= 2 and normalised[1] == ":":
        return True
    return any(part == ".." for part in normalised.split("/"))


def classify_archive_members(names_and_sizes: list[tuple[str, int]]) -> tuple[list[str], str, list[str]]:
    """List member names without reading their bytes. Oversized or unsafe archives are partial."""
    listed: list[str] = []
    warnings: list[str] = []
    total = 0
    status = "full"
    for name, size in names_and_sizes:
        if len(listed) >= MAX_ARCHIVE_ENTRIES:
            warnings.append(f"stopped at {MAX_ARCHIVE_ENTRIES} entries")
            status = "partial"
            break
        total += max(size, 0)
        if total > MAX_DECLARED_UNCOMPRESSED:
            warnings.append("declared uncompressed size exceeds the zip-bomb cap")
            status = "partial"
            break
        if unsafe_archive_name(name):
            warnings.append(f"unsafe member name: {name}")
            status = "partial"
        listed.append(name)
    return listed, status, warnings


def guess_language(text: str) -> str | None:
    if any(ch in "ąćęłńóśźżĄĆĘŁŃÓŚŹŻ" for ch in text):
        return "pl"
    letters = [ch for ch in text if ch.isalpha()]
    if not letters:
        return None
    if sum(1 for ch in letters if ch.isascii()) / len(letters) > 0.9:
        return "en"
    return None


def extract_file(
    path: str,
    *,
    rel_path: str,
    ext: str,
    magic: str | None,
    size: int,
    opener: Callable[[str], BinaryIO] | None = None,
    ocr_runner: Callable | None = None,
    ffprobe_runner: Callable[[str], dict | None] | None = None,
) -> Extraction:
    """Extract one file. `opener` defaults to the scanner's read-only open."""
    open_fn = opener or open_read_only
    evidence: dict = {}
    kind = profile_kind(rel_path, ext, magic)
    if kind:
        evidence["profile_kind"] = kind
    if is_manual_review(ext, magic):
        # Legacy OLE, PST, 7z and RAR are not opened. They stay on manual review.
        evidence["manual_review"] = True
        evidence["reason"] = MANUAL_REVIEW_REASON
        return _finish(None, evidence=evidence, status="metadata_only", summary=MANUAL_REVIEW_REASON)
    try:
        if size > MAX_PARSE_BYTES and ext not in _TEXT_EXT:
            evidence.update({"reason": "file exceeds extraction size cap"})
            return _finish(None, evidence=evidence, status="partial")
        if _is_ooxml(ext) or _is_odf(ext):
            with open_fn(path) as handle:
                return _office(handle, ext, evidence)
        if magic == "gzip" or ext in {"gz", "tgz"}:
            with open_fn(path) as handle:
                return _gzip(handle, evidence)
        if magic == "zip" or ext == "zip":
            with open_fn(path) as handle:
                return _zip(handle, evidence)
        if ext == "tar":
            with open_fn(path) as handle:
                return _tar(handle, evidence)
        if magic == "pdf" or ext == "pdf":
            with open_fn(path) as handle:
                return _pdf(handle.read(MAX_PARSE_BYTES + 1), evidence)
        if magic in {"jpeg", "png", "gif"} or ext in _IMAGE_EXT:
            with open_fn(path) as handle:
                return _image(handle.read(MAX_PARSE_BYTES + 1), evidence, ocr_runner)
        if ext in _AUDIO_EXT or magic in {"mp3_id3"}:
            with open_fn(path) as handle:
                return _audio(handle.read(MAX_PARSE_BYTES + 1), evidence)
        if ext in _VIDEO_EXT or magic in {"mp4", "riff_avi"}:
            return _video(path, evidence, ffprobe_runner)
        if kind == "sqlite_database" or magic == "sqlite":
            return _sqlite(path, evidence)
        if ext in _TEXT_EXT or (not ext and magic is None):
            with open_fn(path) as handle:
                return _plain(handle.read(SAMPLE_CHARS * 4), evidence)
        if kind:
            return _finish(None, evidence=evidence, status="metadata_only")
        evidence["extractor"] = "none"
        return _finish(
            None,
            evidence=evidence,
            status="metadata_only",
            summary=f"no content extractor for {magic or ext or 'unknown'}",
        )
    except Exception as exc:  # noqa: BLE001 — one bad file must not abort the scan
        evidence["extraction_error"] = f"{type(exc).__name__}: {exc}"[:300]
        return _finish(None, evidence=evidence, status="failed", summary=evidence["extraction_error"])


def enrich_content(db, output: Path, *, opener: Callable[[str], BinaryIO] | None = None, on_item=None, on_progress=None) -> Path:
    """Fill extraction fields on stored files and write extraction.md under `output`."""
    from .db import Database

    assert isinstance(db, Database)
    batch: list = []
    batch_size = 500
    for rec in list(db.iter_files()):
        if on_item is not None:
            if batch:
                db.upsert_files(batch)
                batch.clear()
            on_item(rec)
        if on_progress is not None:
            on_progress(rec)
        if _should_extract(rec):
            result = extract_file(
                rec.path,
                rel_path=rec.rel_path,
                ext=rec.ext,
                magic=rec.magic_type,
                size=rec.size,
                opener=opener,
            )
            rec.extraction_status = result.status
            rec.content_sample = result.sample
            rec.summary = result.summary
            if result.language:
                rec.language = result.language
            rec.evidence.update(result.evidence)
            batch.append(rec)
        elif _should_check_signature(rec):
            info = authenticode_status(rec.path)
            if info is not None:
                rec.evidence["authenticode"] = info
                batch.append(rec)
        if len(batch) >= batch_size:
            db.upsert_files(batch)
            batch.clear()
    if batch:
        db.upsert_files(batch)
    report = output / "extraction.md"
    rows = [rec for rec in db.iter_files() if rec.extraction_status in {"failed", "partial"}]
    lines = [
        "# Extraction",
        "",
        "Content was read in place. Archives were listed, not unpacked. OCR and ffprobe are optional.",
        "",
        "## Failures and partial extracts",
        "",
        "| Path | Status | Detail |",
        "| --- | --- | --- |",
    ]
    if rows:
        for rec in rows:
            detail = (
                (rec.evidence or {}).get("extraction_error") or (rec.evidence or {}).get("reason") or rec.summary or ""
            )
            lines.append(f"| `{rec.path}` | {rec.extraction_status} | {str(detail).replace('|', '/')} |")
    else:
        lines.append("| | | none |")
    lines.append("")
    report.write_text("\n".join(lines), encoding="utf-8")
    return report


_WALK_POLICY = default_walk_policy()


def _should_check_signature(rec) -> bool:
    """Only plain .exe and .dll: a valid Authenticode signature makes it a published program.

    Bulk trees (WinSxS, Windows\\Installer, node_modules) are skipped — they are
    rule-based delete candidates and never asked about.
    """
    if rec.is_dir or rec.is_reparse_point or rec.scan_error:
        return False
    # ponytail: about 2-4 ms per file, so ~2 min for 40k DLLs; skip pool A/B trees if that hurts.
    if rec.ext not in {"exe", "dll"} or (rec.magic_type or "").casefold() != "pe":
        return False
    if "authenticode" in (rec.evidence or {}):
        return False
    return not under_meta_only_dir(rec.rel_path, _WALK_POLICY)


def _should_extract(rec) -> bool:
    if rec.is_dir or rec.is_reparse_point:
        return False
    # The walk already decided not to open these bytes (bulk tree or known binary).
    if (rec.evidence or {}).get("content_deferred"):
        return False
    if rec.extraction_status not in (None, "none"):
        return False
    if rec.scan_error in _UNREAD:
        return False
    return not (rec.magic_type in _SKIP_MAGIC or rec.ext in {"exe", "dll", "sys"})


def _is_ooxml(ext: str) -> bool:
    return ext in {"docx", "xlsx", "pptx"}


def _is_odf(ext: str) -> bool:
    return ext in {"odt", "ods", "odp"}


def _finish(text: str | None, *, evidence: dict, status: str, summary: str | None = None) -> Extraction:
    if text:
        language = guess_language(text)
        truncated = len(text) > SAMPLE_CHARS
        sample = text[:SAMPLE_CHARS]
        if truncated and status == "full":
            status = "partial"
        short = " ".join(sample.split())[:180]
        return Extraction(status=status, sample=sample, summary=summary or short, language=language, evidence=evidence)
    return Extraction(status=status, sample=None, summary=summary, language=None, evidence=evidence)


def _plain(data: bytes, evidence: dict) -> Extraction:
    evidence["extractor"] = "text"
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    if data.startswith(b"\xff\xfe"):
        text = data[2:].decode("utf-16-le", "replace")
    elif data.startswith(b"\xfe\xff"):
        text = data[2:].decode("utf-16-be", "replace")
    else:
        text = data.decode("utf-8", "replace")
    if text.count("\ufffd") > max(3, len(text) // 5):
        evidence["reason"] = "not valid text"
        return _finish(None, evidence=evidence, status="metadata_only", summary="not valid text")
    return _finish(text.strip(), evidence=evidence, status="full")


def _pdf(data: bytes, evidence: dict) -> Extraction:
    evidence["extractor"] = "pdf"
    if len(data) > MAX_PARSE_BYTES:
        evidence["reason"] = "pdf exceeds extraction size cap"
        return _finish(None, evidence=evidence, status="partial", summary="pdf exceeds extraction size cap")
    from pdfminer.high_level import extract_text
    from pdfminer.pdfdocument import PDFDocument
    from pdfminer.pdfparser import PDFParser

    stream = io.BytesIO(data)
    try:
        document = PDFDocument(PDFParser(stream))
        info = document.info[0] if document.info else {}
    except Exception:  # noqa: BLE001 — metadata is optional when the body still parses
        info = {}
    for key, label in (("Title", "title"), ("Author", "author")):
        value = _pdf_value(info.get(key))
        if value:
            evidence[label] = value
    stream.seek(0)
    text = (extract_text(stream, maxpages=MAX_PDF_PAGES) or "").replace("\x0c", "\n").strip()
    if text:
        return _finish(text, evidence=evidence, status="full")
    if evidence.get("title") or evidence.get("author"):
        return _finish(
            None, evidence=evidence, status="metadata_only", summary=evidence.get("title") or evidence.get("author")
        )
    evidence["extraction_error"] = "pdf produced no text"
    return _finish(None, evidence=evidence, status="failed", summary="pdf produced no text")


def _pdf_value(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        text = value.decode("utf-8", "replace").strip("\x00").strip()
    else:
        text = str(value).strip()
    return text or None


def _office(handle: BinaryIO, ext: str, evidence: dict) -> Extraction:
    evidence["extractor"] = ext
    with zipfile.ZipFile(handle) as archive:
        _guard_zip(archive, evidence)
        if evidence.get("reason"):
            return _finish(None, evidence=evidence, status="partial", summary=str(evidence["reason"]))
        props = _core_props(archive)
        evidence.update(props)
        if ext == "docx":
            text = _xml_texts(archive, "word/document.xml", _W_T)
        elif ext == "xlsx":
            text = _xlsx_text(archive)
        elif ext == "pptx":
            text = _pptx_text(archive)
        else:
            text = _xml_texts(archive, "content.xml", _OD_P, itertext=True)
    if text:
        return _finish(text, evidence=evidence, status="full")
    if props:
        return _finish(
            None, evidence=evidence, status="metadata_only", summary=props.get("title") or props.get("author")
        )
    return _finish(None, evidence=evidence, status="failed", summary=f"{ext} contained no text")


def _guard_zip(archive: zipfile.ZipFile, evidence: dict) -> None:
    listed, status, warnings = classify_archive_members(
        [(info.filename, info.file_size) for info in archive.infolist()]
    )
    if warnings:
        evidence["archive_warnings"] = warnings
        evidence["reason"] = "; ".join(warnings)
    evidence["archive_entries"] = listed
    if status != "full":
        evidence["archive_status"] = status


def _xml_texts(archive: zipfile.ZipFile, name: str, tag: str, *, itertext: bool = False) -> str:
    if name not in archive.namelist():
        return ""
    root = ET.fromstring(archive.read(name)[:MAX_MEMBER_BYTES])
    if itertext:
        parts = ["".join(node.itertext()) for node in root.iter(tag)]
    else:
        parts = [node.text or "" for node in root.iter(tag)]
    return "\n".join(part.strip() for part in parts if part and part.strip())


def _xlsx_text(archive: zipfile.ZipFile) -> str:
    shared: list[str] = []
    if "xl/sharedStrings.xml" in archive.namelist():
        root = ET.fromstring(archive.read("xl/sharedStrings.xml")[:MAX_MEMBER_BYTES])
        for item in root:
            shared.append(
                "".join(node.text or "" for node in item.iter() if node.tag.endswith("}t") or node.tag == "t")
            )
    sheets = [name for name in archive.namelist() if name.startswith("xl/worksheets/sheet") and name.endswith(".xml")][
        :3
    ]
    inline: list[str] = []
    for sheet in sheets:
        root = ET.fromstring(archive.read(sheet)[:MAX_MEMBER_BYTES])
        inline.extend(
            node.text or "" for node in root.iter() if (node.tag.endswith("}t") or node.tag == "t") and node.text
        )
    parts = shared + inline
    return "\n".join(part.strip() for part in parts if part and part.strip())


def _pptx_text(archive: zipfile.ZipFile) -> str:
    slides = [name for name in archive.namelist() if name.startswith("ppt/slides/slide") and name.endswith(".xml")][:5]
    chunks = [_xml_texts(archive, slide, _A_T) for slide in slides]
    return "\n".join(chunk for chunk in chunks if chunk)


def _core_props(archive: zipfile.ZipFile) -> dict:
    if "docProps/core.xml" not in archive.namelist():
        return {}
    root = ET.fromstring(archive.read("docProps/core.xml")[:MAX_MEMBER_BYTES])
    found = {}
    title = root.findtext(f"{_DC}title")
    creator = root.findtext(f"{_DC}creator")
    if title and title.strip():
        found["title"] = title.strip()
    if creator and creator.strip():
        found["author"] = creator.strip()
    return found


def _zip(handle: BinaryIO, evidence: dict) -> Extraction:
    evidence["extractor"] = "zip"
    with zipfile.ZipFile(handle) as archive:
        members = [(info.filename, info.file_size) for info in archive.infolist() if not info.is_dir()]
    listed, status, warnings = classify_archive_members(members)
    evidence["archive_entries"] = listed
    # The engine matches an unpacked copy next to the archive by path and size.
    evidence["archive_sizes"] = dict(members[: len(listed)])
    if warnings:
        evidence["archive_warnings"] = warnings
    sample = "\n".join(listed)
    return _finish(sample, evidence=evidence, status=status, summary=f"{len(listed)} archive entries")


def _tar(handle: BinaryIO, evidence: dict) -> Extraction:
    evidence["extractor"] = "tar"
    with tarfile.open(fileobj=handle, mode="r:*") as archive:
        members = []
        for member in archive:
            if member.isdir():
                continue
            members.append((member.name, member.size))
            if len(members) > MAX_ARCHIVE_ENTRIES:
                break
    listed, status, warnings = classify_archive_members(members)
    evidence["archive_entries"] = listed
    evidence["archive_sizes"] = dict(members[: len(listed)])
    if warnings:
        evidence["archive_warnings"] = warnings
    return _finish("\n".join(listed), evidence=evidence, status=status, summary=f"{len(listed)} archive entries")


def _gzip(handle: BinaryIO, evidence: dict) -> Extraction:
    evidence["extractor"] = "gzip"
    with gzip.GzipFile(fileobj=handle) as compressed:
        name = compressed.name or ""
        if isinstance(name, bytes):
            name = name.decode("utf-8", "replace")
        payload = compressed.read(MAX_GZIP_BYTES + 1)
    evidence["archive_entries"] = [name] if name else ["(gzip stream)"]
    truncated = len(payload) > MAX_GZIP_BYTES
    text = payload[:MAX_GZIP_BYTES].decode("utf-8", "replace")
    status = "partial" if truncated else "full"
    return _finish(text.strip() or name, evidence=evidence, status=status, summary=name or "gzip stream")


def _image(data: bytes, evidence: dict, ocr_runner) -> Extraction:
    evidence["extractor"] = "image"
    if len(data) > MAX_PARSE_BYTES:
        evidence["reason"] = "image exceeds extraction size cap"
        return _finish(None, evidence=evidence, status="partial")
    from PIL import Image

    with Image.open(io.BytesIO(data)) as image:
        image.load()
        exif = image.getexif()
        make = exif.get(0x010F)
        model = exif.get(0x0110)
        if make:
            evidence["camera_make"] = str(make)
        if model:
            evidence["camera_model"] = str(model)
        ocr_text, ocr_note = _ocr(image, ocr_runner)
    if ocr_note:
        evidence["ocr"] = ocr_note
    if ocr_text and ocr_text.strip():
        return _finish(ocr_text.strip(), evidence=evidence, status="full")
    if make or model:
        summary = " ".join(str(part) for part in (make, model) if part)
        return _finish(None, evidence=evidence, status="metadata_only", summary=summary)
    return _finish(None, evidence=evidence, status="metadata_only", summary="image without text metadata")


def _ocr(image, runner) -> tuple[str | None, str | None]:
    if runner is None:
        if shutil.which("tesseract") is None:
            return None, "tesseract unavailable"
        try:
            import pytesseract
        except ImportError:
            return None, "pytesseract unavailable"

        def runner(img):
            return pytesseract.image_to_string(img, lang="pol+eng", timeout=15)

    try:
        return runner(image), None
    except Exception as exc:  # noqa: BLE001 — OCR is optional; keep the EXIF result
        return None, f"ocr failed: {exc}"[:200]


def _audio(data: bytes, evidence: dict) -> Extraction:
    evidence["extractor"] = "id3"
    from mutagen.id3 import ID3, ID3NoHeaderError

    try:
        tags = ID3(io.BytesIO(data))
    except ID3NoHeaderError:
        evidence["reason"] = "no ID3 header"
        return _finish(None, evidence=evidence, status="metadata_only", summary="audio without ID3")
    title = _id3_text(tags, "TIT2")
    artist = _id3_text(tags, "TPE1")
    if title:
        evidence["title"] = title
    if artist:
        evidence["author"] = artist
    summary = " — ".join(part for part in (artist, title) if part) or "audio"
    return _finish(None, evidence=evidence, status="metadata_only", summary=summary)


def _id3_text(tags, key: str) -> str | None:
    frame = tags.get(key)
    if frame is None or not getattr(frame, "text", None):
        return None
    return str(frame.text[0]).strip() or None


def _video(path: str, evidence: dict, runner) -> Extraction:
    evidence["extractor"] = "ffprobe"
    if runner is None:
        if shutil.which("ffprobe") is None:
            evidence["ffprobe"] = "unavailable"
            return _finish(None, evidence=evidence, status="metadata_only", summary="ffprobe unavailable")
        runner = _ffprobe
    try:
        info = runner(path) or {}
    except Exception as exc:  # noqa: BLE001 — a probe failure is recorded, not fatal
        evidence["extraction_error"] = f"{type(exc).__name__}: {exc}"[:300]
        return _finish(None, evidence=evidence, status="failed", summary=evidence["extraction_error"])
    fmt = info.get("format") or {}
    if fmt.get("format_name"):
        evidence["video_format"] = fmt["format_name"]
    if fmt.get("duration"):
        evidence["duration_seconds"] = fmt["duration"]
    streams = info.get("streams") or []
    codecs = [stream.get("codec_name") for stream in streams if stream.get("codec_name")]
    if codecs:
        evidence["codecs"] = codecs
    summary = evidence.get("video_format") or "video"
    return _finish(None, evidence=evidence, status="metadata_only", summary=str(summary))


def _ffprobe(path: str) -> dict:
    import json

    completed = subprocess.run(
        ["ffprobe", "-v", "quiet", "-print_format", "json", "-show_format", "-show_streams", path],
        check=False,
        capture_output=True,
        timeout=15,
    )
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr.decode("utf-8", "replace")[:200] or "ffprobe failed")
    return json.loads(completed.stdout.decode("utf-8"))


def _sqlite(path: str, evidence: dict) -> Extraction:
    evidence["extractor"] = "sqlite"
    try:
        conn = connect_immutable(path)
    except sqlite3.Error as exc:
        evidence["extraction_error"] = str(exc)[:300]
        return _finish(None, evidence=evidence, status="failed", summary=evidence["extraction_error"])
    try:
        tables = [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
    finally:
        conn.close()
    evidence["sqlite_tables"] = tables
    return _finish(None, evidence=evidence, status="metadata_only", summary="sqlite tables: " + ", ".join(tables[:12]))
