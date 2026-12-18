"""Deterministic pools and the final three lists (FINAL_PLAN.md §6 and §9).

Pool A can propose deletion. List 2 is assigned only when every safety condition
holds, including confidence of at least 0.90. Anything uncertain stays on List 1.
Register 3 is only for files that could not be read. The engine never opens the
source partition; it only reads records already stored in the output database.
"""

from __future__ import annotations

import fnmatch
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .manual_review import MANUAL_REVIEW_REASON, apply_manual_review, is_manual_review
from .models import FileRecord

_REGISTER3 = {
    "UNSCANNED_ACCESS_DENIED",
    "UNSCANNED_READ_ERROR",
    "UNSCANNED_ENCRYPTED",
    "UNSCANNED_UNSUPPORTED",
    "UNSCANNED_REPARSE_POINT",
    "RECYCLE_BIN",
}
_SYSTEM_BINARY_EXT = frozenset({"exe", "dll", "sys", "ocx", "drv", "mui", "msi"})
_HIGH_VALUE_GROUPS = frozenset({"multimedia", "mail", "keys", "financial", "design", "databases", "documents"})
# Content the model recognises as obtainable again (or already downloaded). The audit
# keeps only the user's own files: whatever can be downloaded or reinstalled is never
# KEEP (owner decision) — it becomes a delete candidate instead.
# Image/photo bytes recognised without a matching extension (a scan saved as
# "etykieta" with no suffix) are still personal-type: a courier label or a
# document photo must never be deleted on the model's word alone.
_IMAGE_MAGIC = frozenset({"jpeg", "png", "gif", "riff", "heic_brand"})
_REUSABLE_CATEGORIES = frozenset({"system", "cache", "download"})
_REUSABLE_ORIGINS = frozenset({"probably_system", "probably_cache", "probably_download"})
# A folder with an .inf plus a driver binary (.cat/.sys/.dll) is a redistributable
# driver package; the whole subtree is obtainable again from the vendor.
_DRIVER_BINARY_EXTS = frozenset({"cat", "sys", "dll"})
_DRIVER_VENDOR_TOKENS = (
    "intel", "nvidia", "amd", "ati", "broadcom", "realtek", "qualcomm", "atheros",
    "ralink", "mediatek", "synaptics", "alps", "elan", "goodix", "display",
    "graphics", "bluetooth", "audio", "chipset", "wifi", "wlan",
)
_PROVIDER_RE = re.compile(r'Provider(?:Name)?\s*=\s*"?([^"\r\n;]+)', re.IGNORECASE)
_CLASS_RE = re.compile(r"^\s*Class\s*=\s*(\w+)", re.IGNORECASE | re.MULTILINE)
_TOKEN_RE = re.compile(r"%(\w+)%")


def has_personal_signal(payload: dict | None) -> bool:
    """True when the model claims personal, financial or unique user content."""
    if not payload:
        return False
    return bool(
        payload.get("contains_personal_data")
        or payload.get("contains_financial_or_legal_information")
        or payload.get("contains_unique_user_content")
    )


def reusable_reason(payload: dict | None) -> str | None:
    """Reason when the model recognised content that can be obtained again, else None.

    A claim of personal or unique content makes the file personal whatever the
    category says — that case is never treated as obtainable.
    """
    if not payload or has_personal_signal(payload):
        return None
    category = str(payload.get("category") or "")
    origin = str(payload.get("origin_assessment") or "")
    if category in _REUSABLE_CATEGORIES or origin in _REUSABLE_ORIGINS:
        return f"recognised {category or origin} content: obtainable again, not personal data"
    return None


@dataclass
class RuleSet:
    roots: tuple[str, ...]
    cache_dirs: tuple[str, ...]
    cache_files: tuple[str, ...]
    root_files: tuple[str, ...]
    recycle_bin: str
    system_volume: str
    custom_roots: tuple[str, ...]
    user_folders: tuple[str, ...]
    groups: dict[str, frozenset[str]]
    protected_groups: tuple[str, ...]
    delete_threshold: float = 0.90
    near_low: float = 0.70
    near_high: float = 0.90
    old_file_years: float = 15.0

    def personal_exts(self) -> frozenset[str]:
        found: set[str] = set()
        for name in self.protected_groups:
            found.update(self.groups.get(name, ()))
        return frozenset(found)

    def known_exts(self) -> frozenset[str]:
        found: set[str] = set()
        for values in self.groups.values():
            found.update(values)
        return frozenset(found)


def load_rules(path: Path | None = None) -> RuleSet:
    root = Path(__file__).resolve().parents[2]
    rules = root / "rules"
    system = yaml.safe_load((rules / "system_paths.yaml").read_text(encoding="utf-8")) or {}
    protected = yaml.safe_load((rules / "protected_paths.yaml").read_text(encoding="utf-8")) or {}
    types = yaml.safe_load((rules / "file_types.yaml").read_text(encoding="utf-8")) or {}
    decision = yaml.safe_load((rules / "decision_rules.yaml").read_text(encoding="utf-8")) or {}
    if path is not None:
        decision = yaml.safe_load(path.read_text(encoding="utf-8")) or decision
    band = decision.get("near_threshold_band") or [0.70, 0.90]
    groups = {
        name: frozenset(str(ext).casefold() for ext in values)
        for name, values in (types.get("personal_extensions") or {}).items()
    }
    text_like = frozenset(str(ext).casefold() for ext in (types.get("text_like") or []))
    groups["text_like"] = text_like
    manifests = frozenset(str(name).casefold().lstrip(".") for name in (types.get("project_manifests") or []))
    groups["project_manifests"] = manifests
    return RuleSet(
        roots=tuple(system.get("roots") or []),
        cache_dirs=tuple(system.get("cache_dirs") or []),
        cache_files=tuple(system.get("cache_file_globs") or []),
        root_files=tuple(str(name).casefold() for name in (system.get("root_files") or [])),
        recycle_bin=str(system.get("recycle_bin") or "$Recycle.Bin"),
        system_volume=str(system.get("system_volume_information") or "System Volume Information"),
        custom_roots=tuple(protected.get("custom_root_folders") or []),
        user_folders=tuple(protected.get("user_folders") or []),
        groups=groups,
        protected_groups=tuple(types.get("protected_type_groups") or []),
        delete_threshold=float(decision.get("delete_confidence_threshold", 0.90)),
        near_low=float(band[0]),
        near_high=float(band[1]),
        old_file_years=float(decision.get("old_file_years", 15.0)),
    )


@dataclass
class DecisionContext:
    rules: RuleSet
    install_locations: list[str] = field(default_factory=list)
    driver_packages: dict[str, dict] = field(default_factory=dict)


def decide_all(records: list[FileRecord], context: DecisionContext) -> None:
    """Assign every non-directory a list, a verdict and at least one reason."""
    context.driver_packages = _recognise_driver_packages(records, context.rules)
    for rec in records:
        if rec.is_dir:
            rec.reasons = ["directory"]
            continue
        _decide_one(rec, context)
    _apply_duplicates(records, context.rules)
    for rec in records:
        if rec.is_dir:
            continue
        if is_manual_review(rec.ext, rec.magic_type) and rec.list_ != "3":
            apply_manual_review(rec)
        if rec.list_ == "2":
            blockers = list2_blockers(rec, context.rules)
            rec.evidence["safety_rules_satisfied"] = not blockers
            rec.evidence["safety_blockers"] = blockers
            if blockers:
                _demote(rec, blockers)
        else:
            rec.evidence["safety_rules_satisfied"] = False
        if not rec.reasons:
            rec.reasons = ["no rule fired — held for review"]
            rec.list_ = rec.list_ or "1"
            rec.verdict = rec.verdict or "REVIEW"
            rec.subcategory = rec.subcategory or "REVIEW_POSSIBLE_VALUE"


def list2_blockers(rec: FileRecord, rules: RuleSet) -> list[str]:
    """Conditions that forbid List 2. Empty means every safety check passed."""
    blockers: list[str] = []
    confidence = rec.confidence if rec.confidence is not None else 0.0
    if confidence < rules.delete_threshold:
        blockers.append("confidence below 0.90")
    if is_manual_review(rec.ext, rec.magic_type) or rec.evidence.get("manual_review"):
        blockers.append(MANUAL_REVIEW_REASON)
    if _is_personal(rec, rules) and not _is_cache_artifact(rec, rules):
        blockers.append("personal-type file")
    if _in_protected_area(rec, rules) and not _is_cache_artifact(rec, rules) and not _is_paging_file(rec, rules):
        blockers.append("protected area")
    if rec.is_reparse_point or rec.is_offline:
        blockers.append("reparse or offline placeholder")
    if rec.scan_error:
        blockers.append(rec.scan_error)
    if rec.ext_mismatch:
        blockers.append("extension/content mismatch")
    if rec.extraction_status == "failed":
        blockers.append("extraction failed")
    ai = rec.ai or {}
    result = ai.get("result") if isinstance(ai.get("result"), dict) else {}
    if ai and ai.get("valid") is False:
        blockers.append("AI response failed validation")
    if result.get("uncertainties"):
        blockers.append("unresolved uncertainties")
    if result.get("contains_personal_data") or result.get("contains_unique_user_content"):
        blockers.append("model found personal or unique content")
    if rec.verdict != "DELETE":
        blockers.append("verdict is not DELETE")
    if not rec.reasons:
        blockers.append("no recorded evidence")
    if not rec.ext and not rec.magic_type:
        blockers.append("type was not recognised")
    return blockers


def _decide_one(rec: FileRecord, context: DecisionContext) -> None:
    rules = context.rules
    rel = _rel(rec)
    rec.evidence["safety_rules_satisfied"] = False
    if rec.scan_error in _REGISTER3 or rec.scan_error:
        _register3(rec, rec.scan_error or "UNSCANNED_UNSUPPORTED")
        return
    if rec.is_reparse_point or rec.is_offline:
        rec.scan_error = rec.scan_error or "UNSCANNED_REPARSE_POINT"
        _register3(rec, "UNSCANNED_REPARSE_POINT")
        return
    if _under_name(rel, rules.recycle_bin):
        rec.scan_error = "RECYCLE_BIN"
        _register3(rec, "RECYCLE_BIN")
        return
    package = _driver_package_for(rec, context)
    if package is not None:
        folder, info = package
        rec.pool = "A"
        rec.verdict = "DELETE"
        rec.confidence = 1.0
        rec.list_ = "2"
        rec.subcategory = None
        rec.category = rec.category or "system"
        vendor = info.get("vendor") or "unknown vendor"
        display = info.get("folder_display") or folder
        rec.reasons = [
            f"rule pool A: driver package folder {display} ({vendor}) — redistributable, obtainable again"
        ]
        rec.evidence["rule"] = "pool_a"
        rec.evidence["driver_package"] = {"folder": folder, **info}
        return
    pool = _pool(rec, context)
    rec.pool = pool
    if pool == "A":
        rec.verdict = "DELETE"
        rec.confidence = 1.0
        rec.list_ = "2"
        rec.subcategory = None
        rec.category = rec.category or "system"
        rec.reasons = [_pool_a_reason(rec, rules)]
        rec.evidence["rule"] = "pool_a"
        return
    if pool == "B":
        ai = rec.ai or {}
        result = ai.get("result") if isinstance(ai.get("result"), dict) else {}
        reuse = reusable_reason(result)
        rec.list_ = "1"
        if reuse:
            # The model recognised downloadable content with no personal signal:
            # KEEP is not justified (owner decision), but the rule context stays.
            rec.verdict = "REVIEW"
            rec.subcategory = "REVIEW_POSSIBLE_VALUE"
            rec.category = rec.category or _category_for_ext(rec.ext, rules)
            rec.reasons = [f"rule pool B: {reuse}"]
        else:
            rec.verdict = "KEEP"
            rec.confidence = rec.confidence if rec.confidence is not None else 1.0
            rec.subcategory = _pool_b_subcategory(rec, rules)
            rec.category = rec.category or _category_for_ext(rec.ext, rules)
            rec.reasons = [f"rule pool B: {rec.subcategory}"]
        rec.evidence["rule"] = "pool_b"
        return
    rec.pool = "C"
    rec.evidence["rule"] = "pool_c"
    if _apply_executable(rec):
        return
    _apply_model(rec, rules)


def _apply_executable(rec: FileRecord) -> bool:
    """A signed .exe is a published program, not personal data (owner decision).

    Valid Authenticode signature -> List 2 candidate (still gated by list2_blockers:
    a protected area or an extension mismatch demotes it to REVIEW). A missing or
    broken signature keeps the executable on REVIEW with an explicit reason instead
    of the generic "no model result". Returns False when there is no signature
    evidence, so the executable keeps its usual decision path.
    """
    if rec.ext != "exe" or (rec.magic_type or "").casefold() != "pe":
        return False
    info = (rec.evidence or {}).get("authenticode")
    if not isinstance(info, dict):
        return False
    status = str(info.get("status") or "")
    if status == "valid":
        rec.pool = "A"
        rec.verdict = "DELETE"
        rec.confidence = 1.0
        rec.list_ = "2"
        rec.subcategory = None
        rec.category = rec.category or "download"
        rec.reasons = ["rule: executable with a valid Authenticode signature — published program, obtainable again"]
        rec.evidence["rule"] = "signed_executable"
        return True
    rec.list_ = "1"
    rec.verdict = "REVIEW"
    rec.subcategory = "REVIEW_POSSIBLE_VALUE"
    rec.confidence = None
    rec.category = rec.category or "download"
    rec.reasons = [f"executable without a valid digital signature ({status or 'unknown'}) — manual review"]
    rec.evidence["rule"] = "unsigned_executable"
    return True


def _recognise_driver_packages(records: list[FileRecord], rules: RuleSet) -> dict[str, dict]:
    """Folders that are redistributable driver packages (FINAL_PLAN.md §6, owner decision).

    Strong signature: an .inf next to a .cat/.sys/.dll. Installer wrapper: an .inf
    plus an .exe in a folder that contains a strong package below it. Protected
    areas are never recognised. Only stored records are read — no source opens.
    """
    folders: dict[str, dict] = {}
    for rec in records:
        if rec.is_dir:
            continue
        rel = _rel(rec)
        parent = rel.rsplit("/", 1)[0] if "/" in rel else ""
        if not parent:
            continue
        entry = folders.setdefault(parent.casefold(), {"exts": set(), "inf_samples": [], "display": parent})
        if rec.ext:
            entry["exts"].add(rec.ext.casefold())
        if rec.ext.casefold() == "inf" and rec.content_sample:
            entry["inf_samples"].append(rec.content_sample)
    packages: dict[str, dict] = {}
    for folder, entry in folders.items():
        if _folder_protected(folder, rules):
            continue
        if "inf" in entry["exts"] and entry["exts"] & _DRIVER_BINARY_EXTS:
            packages[folder] = _driver_package_info(folder, entry["inf_samples"], entry["display"])
    for folder, entry in folders.items():
        if folder in packages or _folder_protected(folder, rules):
            continue
        if "inf" in entry["exts"] and "exe" in entry["exts"]:
            children = [info for child, info in packages.items() if child.startswith(folder + "/")]
            if children:
                info = _driver_package_info(folder, entry["inf_samples"], entry["display"])
                if not info["vendor"]:
                    info["vendor"] = children[0]["vendor"]
                packages[folder] = info
    return packages


def _driver_package_info(folder: str, inf_samples: list[str], display: str) -> dict:
    vendor = ""
    device_class = ""
    for sample in inf_samples:
        if not vendor:
            provider = _PROVIDER_RE.search(sample)
            if provider:
                value = provider.group(1).strip().strip('"')
                token = _TOKEN_RE.fullmatch(value)
                if token:
                    # INF strings like Provider=%BRCM% resolve in [Strings].
                    resolved = re.search(
                        rf'^\s*{token.group(1)}\s*=\s*"([^"]+)"', sample, re.IGNORECASE | re.MULTILINE
                    )
                    value = resolved.group(1).strip() if resolved else ""
                vendor = value
        found_class = _CLASS_RE.search(sample)
        if found_class and not device_class:
            device_class = found_class.group(1)
        if vendor and device_class:
            break
    if not vendor:
        vendor = next((token for token in _DRIVER_VENDOR_TOKENS if token in folder.split("/")), "")
    return {"vendor": vendor, "class": device_class, "folder_display": display}


def _driver_package_for(rec: FileRecord, context: DecisionContext) -> tuple[str, dict] | None:
    """The recognised package folder this file belongs to, or None.

    Personal-type files, files the model flagged as personal, mismatched or
    manual-review files never ride along with the package — they keep their
    own, more careful decision path.
    """
    if not context.driver_packages:
        return None
    rules = context.rules
    if _is_personal(rec, rules) or rec.ext_mismatch or is_manual_review(rec.ext, rec.magic_type):
        return None
    ai = rec.ai or {}
    result = ai.get("result") if isinstance(ai.get("result"), dict) else {}
    if has_personal_signal(result):
        return None
    rel = _rel(rec).casefold()
    parent = rel.rsplit("/", 1)[0] if "/" in rel else ""
    best: str | None = None
    for folder in context.driver_packages:
        if parent == folder or parent.startswith(folder + "/"):
            if best is None or len(folder) > len(best):
                best = folder
    if best is None:
        return None
    return best, context.driver_packages[best]


def _folder_protected(folder: str, rules: RuleSet) -> bool:
    parts = [part for part in folder.casefold().split("/") if part]
    if not parts:
        return False
    if any(parts[0] == root.casefold() for root in rules.custom_roots):
        return True
    user_folders = {name.casefold() for name in rules.user_folders}
    return any(part in user_folders for part in parts)


def _apply_model(rec: FileRecord, rules: RuleSet) -> None:
    ai = rec.ai or {}
    result = ai.get("result") if isinstance(ai.get("result"), dict) else None
    if ai.get("error") == "unreachable" or (ai and ai.get("valid") is False):
        rec.list_ = "1"
        rec.verdict = "REVIEW"
        rec.subcategory = "REVIEW_UNSCANNED" if ai.get("error") else "REVIEW_POSSIBLE_VALUE"
        rec.confidence = None
        rec.reasons = list(rec.reasons) or [
            "AI response failed validation" if ai.get("valid") is False else "LLM unreachable"
        ]
        return
    if not result:
        rec.list_ = "1"
        rec.verdict = "REVIEW"
        rec.subcategory = "REVIEW_POSSIBLE_VALUE"
        rec.reasons = ["ambiguous file — no model result"]
        return
    verdict = str(result.get("verdict") or "REVIEW")
    try:
        confidence = float(result.get("confidence"))
    except (TypeError, ValueError):
        confidence = 0.0
    rec.confidence = confidence
    rec.category = result.get("category") or rec.category or "unknown"
    rec.reasons = list(result.get("reasons") or ["model returned no reason"])
    reuse = reusable_reason(result)
    if reuse and verdict != "DELETE":
        # Reusable content is never KEEP (owner decision): it becomes a delete
        # candidate that still has to clear every safety rule, else REVIEW.
        verdict = "DELETE"
        rec.reasons.append(reuse)
    if rules.near_low <= confidence < rules.near_high and verdict == "DELETE":
        rec.evidence["near_threshold"] = True
    if (
        verdict == "DELETE"
        and confidence >= rules.delete_threshold
        and not _is_very_old(rec, rules)
        and not list2_blockers(_preview_delete(rec), rules)
    ):
        rec.verdict = "DELETE"
        rec.list_ = "2"
        rec.subcategory = None
        return
    if verdict == "DELETE" and _is_very_old(rec, rules):
        rec.reasons.append(
            f"file is older than {rules.old_file_years:g} years — held for review instead of automatic deletion"
        )
    rec.verdict = "KEEP" if verdict == "KEEP" else "REVIEW"
    rec.list_ = "1"
    if verdict == "KEEP" and confidence >= 0.9 and not rec.ext_mismatch:
        rec.subcategory = "KEEP_HIGH_VALUE"
    elif ai.get("error") or rec.extraction_status == "failed":
        rec.subcategory = "REVIEW_UNSCANNED"
    else:
        rec.subcategory = "REVIEW_POSSIBLE_VALUE"


def _preview_delete(rec: FileRecord) -> FileRecord:
    """Blocker check must see a DELETE verdict without mutating the record first."""
    clone = FileRecord(path=rec.path, rel_path=rec.rel_path, name=rec.name, ext=rec.ext)
    clone.__dict__.update(rec.__dict__)
    clone.verdict = "DELETE"
    return clone


def _pool(rec: FileRecord, context: DecisionContext) -> str:
    if _pool_a(rec, context):
        return "A"
    if _pool_b(rec, context):
        return "B"
    return "C"


def _pool_a(rec: FileRecord, context: DecisionContext) -> bool:
    rules = context.rules
    if rec.is_reparse_point or rec.is_offline:
        return False
    if _is_personal(rec, rules) and not _is_cache_artifact(rec, rules):
        return False
    if not (_under_system_root(rec, rules) or _is_cache_artifact(rec, rules) or _is_paging_file(rec, rules)):
        return False
    if _is_cache_artifact(rec, rules) or _is_paging_file(rec, rules):
        return True
    return _is_system_owner(rec) or _covered_by_app(rec, context.install_locations) or _is_system_binary(rec)


def _pool_b(rec: FileRecord, context: DecisionContext) -> bool:
    rules = context.rules
    if not rec.ext or _unusual_ext(rec, rules):
        return False
    if _covered_by_app(rec, context.install_locations):
        return False
    if not _in_protected_area(rec, rules):
        return False
    if _is_cache_artifact(rec, rules):
        return False
    return _is_personal(rec, rules)


def _apply_duplicates(records: list[FileRecord], rules: RuleSet) -> None:
    groups: dict[str, list[FileRecord]] = {}
    for rec in records:
        if rec.is_dir or not rec.quick_hash:
            continue
        groups.setdefault(rec.quick_hash, []).append(rec)
    for members in groups.values():
        if len(members) < 2:
            continue
        keepers = [rec for rec in members if rec.list_ == "1"]
        system = [rec for rec in members if rec.list_ == "2" and rec.evidence.get("rule") == "pool_a"]
        if keepers:
            primary = keepers[0]
            for rec in members:
                if rec is primary or rec.list_ == "3":
                    continue
                rec.list_ = "1"
                rec.verdict = "REVIEW"
                rec.subcategory = "REVIEW_DUPLICATE"
                rec.dup_of = primary.path
                if "duplicate of a file kept for review" not in rec.reasons:
                    rec.reasons.append("duplicate of a file kept for review")
            continue
        if system:
            primary = system[0]
            for rec in members:
                if rec is primary or rec.list_ == "3" or _is_personal(rec, rules):
                    continue
                rec.list_ = "2"
                rec.verdict = "DELETE"
                rec.confidence = 1.0
                rec.subcategory = None
                rec.dup_of = primary.path
                rec.reasons = ["duplicate of system file"]
                rec.evidence["rule"] = "system_duplicate"


def _demote(rec: FileRecord, blockers: list[str]) -> None:
    rec.list_ = "1"
    rec.verdict = "REVIEW"
    rec.subcategory = "REVIEW_POSSIBLE_VALUE"
    rec.evidence["demoted_from_list_2"] = True
    note = "safety rules blocked List 2: " + "; ".join(blockers)
    if note not in rec.reasons:
        rec.reasons.append(note)


def _register3(rec: FileRecord, status: str) -> None:
    rec.list_ = "3"
    rec.verdict = "REVIEW"
    rec.subcategory = status
    rec.pool = None
    rec.confidence = None
    rec.reasons = [status]
    rec.evidence["rule"] = "register_3"


def _pool_a_reason(rec: FileRecord, rules: RuleSet) -> str:
    if _is_paging_file(rec, rules):
        return "rule pool A: paging or hibernation file"
    if _is_cache_artifact(rec, rules):
        return "rule pool A: regenerable cache"
    return "rule pool A: recognised system file"


def _is_very_old(rec: FileRecord, rules: RuleSet) -> bool:
    """Very old files can be unique pre-download-era material; age protects them."""
    if rules.old_file_years <= 0:
        return False
    stamps = [stamp for stamp in (rec.mtime, rec.ctime) if stamp is not None]
    if not stamps:
        return False
    age_limit = rules.old_file_years * 365.25 * 86400
    return (time.time() - max(stamps)) >= age_limit


def _pool_b_subcategory(rec: FileRecord, rules: RuleSet) -> str:
    group = _group_of(rec.ext, rules)
    if group in _HIGH_VALUE_GROUPS and rec.ext not in {"txt", "md", "csv", "json", "xml", "html", "htm", "log"}:
        return "KEEP_HIGH_VALUE"
    return "REVIEW_POSSIBLE_VALUE"


def _category_for_ext(ext: str, rules: RuleSet) -> str:
    group = _group_of(ext, rules)
    return {
        "multimedia": "personal_photo",
        "mail": "mail_store",
        "databases": "database",
        "archives": "archive",
        "code": "code_project",
        "design": "design_project",
        "financial": "financial_document",
        "documents": "document",
        "keys": "document",
    }.get(group or "", "unknown")


def _group_of(ext: str, rules: RuleSet) -> str | None:
    for name, values in rules.groups.items():
        if ext in values:
            return name
    return None


def _is_personal(rec: FileRecord, rules: RuleSet) -> bool:
    if _is_named_cache_file(rec, rules) and (_in_cache_dir(rec, rules) or _under_system_root(rec, rules)):
        return False
    return rec.ext in rules.personal_exts() or (rec.magic_type or "").casefold() in _IMAGE_MAGIC


def _is_named_cache_file(rec: FileRecord, rules: RuleSet) -> bool:
    return any(fnmatch.fnmatchcase(rec.name.casefold(), pattern.casefold()) for pattern in rules.cache_files)


def _in_cache_dir(rec: FileRecord, rules: RuleSet) -> bool:
    rel = _rel(rec)
    return any(_under_glob(rel, pattern) for pattern in rules.cache_dirs)


def _is_cache_artifact(rec: FileRecord, rules: RuleSet) -> bool:
    if _is_named_cache_file(rec, rules) and (_in_cache_dir(rec, rules) or _under_system_root(rec, rules)):
        return True
    return _in_cache_dir(rec, rules) and not _is_personal(rec, rules)


def _unusual_ext(rec: FileRecord, rules: RuleSet) -> bool:
    return bool(rec.ext) and rec.ext not in rules.known_exts() and rec.ext not in _SYSTEM_BINARY_EXT


def _is_system_binary(rec: FileRecord) -> bool:
    return rec.magic_type == "pe" or rec.ext in _SYSTEM_BINARY_EXT


def _is_system_owner(rec: FileRecord) -> bool:
    sid = (rec.owner_sid or "").casefold()
    name = (rec.owner_name or "").casefold()
    if sid == "s-1-5-18" or sid.startswith(("s-1-5-18-", "s-1-5-80-")):
        return True
    return name in {"system", "trustedinstaller", "nt authority\\system"} or "trustedinstaller" in name


def _is_paging_file(rec: FileRecord, rules: RuleSet) -> bool:
    return "/" not in _rel(rec) and rec.name.casefold() in rules.root_files


def _under_system_root(rec: FileRecord, rules: RuleSet) -> bool:
    rel = _rel(rec)
    if _under_name(rel, rules.system_volume):
        return True
    head = rel.split("/", 1)[0]
    return any(head.casefold() == root.casefold() for root in rules.roots)


def _in_protected_area(rec: FileRecord, rules: RuleSet) -> bool:
    rel = _rel(rec)
    if not rel:
        return False
    head = rel.split("/", 1)[0]
    if any(head.casefold() == root.casefold() for root in rules.custom_roots):
        return True
    parts = [part.casefold() for part in rel.split("/")]
    return any(part.casefold() in {folder.casefold() for folder in rules.user_folders} for part in parts)


def _covered_by_app(rec: FileRecord, locations: list[str]) -> bool:
    rel = _rel(rec)
    full = rec.path.replace("\\", "/").casefold()
    for raw in locations:
        loc = raw.replace("\\", "/").casefold().strip("/")
        if len(loc) >= 2 and loc[1] == ":":
            loc = loc[2:].lstrip("/")
        if not loc:
            continue
        if (
            rel == loc
            or rel.startswith(loc + "/")
            or full.endswith("/" + loc)
            or ("/" + loc + "/") in ("/" + rel + "/")
        ):
            return True
    return False


def _under_name(rel: str, name: str) -> bool:
    return any(part.casefold() == name.casefold() for part in rel.split("/"))


def _under_glob(rel: str, pattern: str) -> bool:
    parts = [part.casefold() for part in rel.split("/") if part]
    pats = [part.casefold() for part in pattern.replace("\\", "/").split("/") if part]
    if not pats or len(parts) < len(pats):
        return False
    for start in range(len(parts) - len(pats) + 1):
        window = parts[start : start + len(pats)]
        if all(fnmatch.fnmatchcase(part, pat) for part, pat in zip(window, pats, strict=False)):
            return True
    return False


def _rel(rec: FileRecord) -> str:
    return rec.rel_path.replace("\\", "/").strip("/")
