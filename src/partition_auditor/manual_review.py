"""Formats whose content is not extracted and that must not become deletion candidates.

Owner decision: legacy OLE (.doc, .xls, .ppt), PST, 7z and RAR stay on KEEP / REVIEW
until a dedicated reader exists. This matches FINAL_PLAN.md §9.1 (personal and mail
types never reach List 2) and §9.2 (incomplete extraction is List 1).
"""

from __future__ import annotations

MANUAL_REVIEW_REASON = "unsupported format - manual review"

_EXTENSIONS = frozenset({"doc", "xls", "ppt", "pst", "7z", "rar"})
_MAGIC = frozenset({"sevenzip", "rar"})


def is_manual_review(ext: str, magic: str | None) -> bool:
    """True for the formats we refuse to parse and refuse to mark for deletion."""
    if ext in _EXTENSIONS:
        return True
    return magic in _MAGIC


def review_category(ext: str, magic: str | None) -> str:
    if ext == "pst":
        return "mail_store"
    if ext in {"7z", "rar"} or magic in _MAGIC:
        return "archive"
    return "document"


def apply_manual_review(record) -> None:
    """Force KEEP/REVIEW. Clears a DELETE verdict and never sets list 2."""
    record.verdict = "REVIEW"
    record.list_ = "1"
    record.subcategory = "REVIEW_POSSIBLE_VALUE"
    record.category = review_category(record.ext, record.magic_type)
    record.confidence = None
    if MANUAL_REVIEW_REASON not in record.reasons:
        record.reasons.append(MANUAL_REVIEW_REASON)
    record.summary = record.summary or MANUAL_REVIEW_REASON
    record.evidence["manual_review"] = True
    record.evidence["reason"] = MANUAL_REVIEW_REASON
    if record.ai:
        record.ai = {**record.ai, "overridden": MANUAL_REVIEW_REASON}
