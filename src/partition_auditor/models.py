"""Data model: one record per scanned file (FINAL_PLAN.md §5.1, §8.3, §9)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class FileRecord:
    """Everything the auditor knows about one file on the scanned partition.

    Paths are stored exactly as found (no normalisation, §2 rule 12). Classification fields
    (pool … dup_of) are filled in later by the decision engine.
    """

    # identity
    path: str                      # full path as found, e.g. r"D:\Users\Jan\x.pdf"
    rel_path: str                  # relative to the scan root, forward slashes
    name: str
    ext: str                       # lower-case, without the dot
    is_dir: bool = False
    # size and time
    size: int = 0
    allocated_size: int | None = None
    mtime: float | None = None
    ctime: float | None = None
    atime: float | None = None
    # NTFS
    attributes: int = 0
    is_reparse_point: bool = False
    is_offline: bool = False
    file_id: str | None = None
    hard_links: int | None = None
    owner_sid: str | None = None
    owner_name: str | None = None
    zone_id: int | None = None
    zone_host: str | None = None
    ads_names: list[str] = field(default_factory=list)
    # content signals
    magic_type: str | None = None
    ext_mismatch: bool = False
    entropy: float | None = None
    quick_hash: str | None = None
    sha256: str | None = None
    # extraction
    extraction_status: str = "none"   # none | metadata_only | partial | full | failed
    content_sample: str | None = None
    summary: str | None = None
    language: str | None = None
    # scan problems (Register 3)
    scan_error: str | None = None     # UNSCANNED_* / RECYCLE_BIN
    # classification
    pool: str | None = None           # A | B | C
    category: str | None = None
    verdict: str | None = None        # KEEP | DELETE | REVIEW
    confidence: float | None = None   # 0..1
    subcategory: str | None = None    # KEEP_HIGH_VALUE | REVIEW_* | UNSCANNED_*
    list_: str | None = None          # "1" | "2" | "3"
    reasons: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    ai: dict[str, Any] | None = None
    dup_of: str | None = None


def make_record(**fields: Any) -> FileRecord:
    return FileRecord(**fields)


JSON_FIELDS = ("ads_names", "reasons", "evidence", "ai")
INT_FIELDS = {"size", "allocated_size", "attributes", "hard_links", "zone_id"}
FLOAT_FIELDS = {"mtime", "ctime", "atime", "entropy", "confidence"}
BOOL_FIELDS = {"is_dir", "is_reparse_point", "is_offline", "ext_mismatch"}
SCALAR_FIELDS = tuple(
    f.name for f in FileRecord.__dataclass_fields__.values() if f.name not in JSON_FIELDS
)
