"""File type from magic bytes, plus a small entropy signal (FINAL_PLAN.md §5.1).

Extensions are a hint. A mismatch is recorded; it is not by itself a reason to delete.
Signatures live in rules/file_types.yaml. Several pairs at the same offset are
alternatives (GIF87a or GIF89a). Pairs at different offsets must all match.
When more than one type matches, the one that covers the furthest byte wins,
so a HEIC brand outranks a generic MP4 `ftyp` and WAVE outranks generic RIFF.
"""

from __future__ import annotations

import math
from collections import Counter
from functools import lru_cache
from pathlib import Path

import yaml

from .paths import rules_dir

# Extensions that agree with a magic type. Office Open XML and similar containers
# are ZIP files; a .docx with a PK header is not a mismatch.
_AGREEING_EXTENSIONS: dict[str, frozenset[str]] = {
    "pdf": frozenset({"pdf"}),
    "png": frozenset({"png"}),
    "jpeg": frozenset({"jpg", "jpeg", "jpe", "jfif"}),
    "gif": frozenset({"gif"}),
    "zip": frozenset({
        "zip", "jar", "docx", "xlsx", "xlsm", "pptx", "odt", "ods", "odp", "epub",
        # Packages that are ZIP files inside: Jenkins plugins, NuGet, VSIX, Python wheels,
        # Java web archives, Android, Firefox add-ons, MSIX/AppX, KMZ.
        "hpi", "jpi", "nupkg", "snupkg", "vsix", "whl", "war", "ear", "apk", "aar", "xpi",
        "msix", "msixbundle", "appx", "appxbundle", "kmz", "docm", "pptm", "dotx", "xltx",
    }),
    "rar": frozenset({"rar"}),
    "sevenzip": frozenset({"7z"}),
    "gzip": frozenset({"gz", "tgz", "gzip"}),
    "bzip2": frozenset({"bz2"}),
    "xz": frozenset({"xz"}),
    # Windows PE images under other names: codecs (.acm), DirectShow filters (.ax), TWAIN
    # sources (.ds), TAPI providers (.tsp), resource DLLs (.mui/.mun/.rll), font resources,
    # Python/Node native modules, Excel add-ins and WinRT metadata.
    "pe": frozenset({
        "exe", "dll", "sys", "scr", "ocx", "cpl", "drv", "efi", "com",
        "acm", "ax", "ds", "tsp", "mui", "mun", "rll", "fon", "pyd", "node", "xll", "winmd",
    }),
    "elf": frozenset({"so", "elf", "out", "bin"}),
    "ole": frozenset({"doc", "xls", "ppt", "msi", "mst", "msp", "pst", "msg"}),
    "sqlite": frozenset({"sqlite", "sqlite3", "db"}),
    "riff": frozenset({"wav", "avi", "webp"}),
    "riff_wave": frozenset({"wav"}),
    "riff_avi": frozenset({"avi"}),
    "mp3_id3": frozenset({"mp3"}),
    "mp4": frozenset({"mp4", "m4a", "m4v", "mov", "avif"}),  # AVIF is an ftyp container too
    "heic_brand": frozenset({"heic", "heif"}),
    "registry": frozenset({"dat"}),
}

_ENTROPY_BYTES = 1024


def default_rules_path() -> Path:
    """rules/file_types.yaml next to the repository sources or the built exe."""
    return rules_dir() / "file_types.yaml"


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte of the first 1 KB (or of `data` if shorter)."""
    sample = data[:_ENTROPY_BYTES]
    if not sample:
        return 0.0
    total = len(sample)
    entropy = 0.0
    for count in Counter(sample).values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def detect_type(header: bytes, ext: str, *, rules_path: Path | None = None) -> tuple[str | None, bool]:
    """Return `(magic_type, extension_mismatch)`.

    `ext` is lower-case and without the dot. An empty extension does not disagree
    with a detected type. Unknown content is not a mismatch.
    """
    magic = _best_magic(header, _load_signatures(str(rules_path or default_rules_path())))
    if magic is None or ext == "":
        return magic, False
    agreeing = _AGREEING_EXTENSIONS.get(magic, frozenset())
    return magic, ext not in agreeing


@lru_cache(maxsize=4)
def _load_signatures(path: str) -> tuple[tuple[str, tuple[tuple[int, bytes], ...]], ...]:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    magic = raw.get("magic") or {}
    table: list[tuple[str, tuple[tuple[int, bytes], ...]]] = []
    for name, pairs in magic.items():
        parsed: list[tuple[int, bytes]] = []
        for pair in pairs or []:
            offset, hex_sig = pair
            parsed.append((int(offset), bytes.fromhex(str(hex_sig))))
        table.append((str(name), tuple(parsed)))
    return tuple(table)


def _best_magic(header: bytes, table: tuple[tuple[str, tuple[tuple[int, bytes], ...]], ...]) -> str | None:
    best_name: str | None = None
    best_spec = -1
    for name, pairs in table:
        spec = _specificity(header, pairs)
        if spec is not None and spec > best_spec:
            best_name = name
            best_spec = spec
    return best_name


def _specificity(header: bytes, pairs: tuple[tuple[int, bytes], ...]) -> int | None:
    if not pairs:
        return None
    offsets = {offset for offset, _ in pairs}
    if len(offsets) == 1:
        matched = [
            offset + len(sig)
            for offset, sig in pairs
            if len(header) >= offset + len(sig) and header[offset : offset + len(sig)] == sig
        ]
        return max(matched) if matched else None
    end = 0
    for offset, sig in pairs:
        if len(header) < offset + len(sig) or header[offset : offset + len(sig)] != sig:
            return None
        end = max(end, offset + len(sig))
    return end
