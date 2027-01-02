"""Deterministic pools and the final three lists (FINAL_PLAN.md §6 and §9).

Pool A can propose deletion. List 2 is assigned only when every safety condition
holds, including confidence of at least 0.90. Anything uncertain stays on List 1.
Register 3 is only for files that could not be read. The engine never opens the
source partition; it only reads records already stored in the output database.
"""

from __future__ import annotations

import fnmatch
import posixpath
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .authenticode import SIGNABLE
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
# A folder with a device-driver .inf plus a driver binary (.cat/.sys/.dll) is a
# redistributable driver package; the whole subtree is obtainable again from the vendor.
# Only an INF whose [Version] section names a device setup class counts: autorun.inf
# ([autorun]) and application setup INFs (ieuinit.inf) sit next to DLLs on game, DVD
# and Windows folders and must never turn those trees into delete candidates.
_DRIVER_BINARY_EXTS = frozenset({"cat", "sys", "dll"})
_INF_VERSION_RE = re.compile(r"^\s*\[\s*version\s*\]", re.IGNORECASE | re.MULTILINE)
_INF_DEVICE_CLASS_RE = re.compile(r"^\s*Class(?:Guid)?\s*=\s*\S", re.IGNORECASE | re.MULTILINE)
_DRIVER_VENDOR_TOKENS = (
    "intel", "nvidia", "amd", "ati", "broadcom", "realtek", "qualcomm", "atheros",
    "ralink", "mediatek", "synaptics", "alps", "elan", "goodix", "display",
    "graphics", "bluetooth", "audio", "chipset", "wifi", "wlan",
)
_PROVIDER_RE = re.compile(r'Provider(?:Name)?\s*=\s*"?([^"\r\n;]+)', re.IGNORECASE)
_CLASS_RE = re.compile(r"^\s*Class\s*=\s*(\w+)", re.IGNORECASE | re.MULTILINE)
_TOKEN_RE = re.compile(r"%(\w+)%")
# Visual Studio / MSBuild output: a folder with one of these names whose parent holds a
# project or solution file is rebuilt from that project (Dll1/Release, App/bin, Sln/x64).
_BUILD_DIRS = frozenset({"bin", "obj", "debug", "release", "x64", "x86", "win32", "arm64"})
_PROJECT_EXTS = frozenset({"sln", "vcxproj", "csproj", "vbproj", "fsproj"})
# Facts instead of guesses (owner decision 2026-12-20): these rules are proved by the
# file itself, so they are the second proof a protected area asks for and a model's
# doubts do not hold them back. A copy of an archive member counts once its CRC32 agrees.
_FACT_RULES = frozenset({"empty_file", "public_certificate", "app_shortcut", "public_package", "exact_duplicate"})
_CERT_EXTS = frozenset({"cer", "crt", "der"})
_LAUNCH_EXTS = frozenset({"exe", "com", "msc", "cpl"})
_SIGNED_KIND = {"exe": "executable", "dll": "DLL", "msi": "installer package"}  # others: app package
# Which of several identical copies stays: one in a transient folder or named like a copy
# ("x (1).pdf", "x - Copy.pdf", "x — kopia.pdf") goes first.
_TRANSIENT_DIRS = frozenset({"desktop", "downloads", "temp", "tmp"})
_COPY_SUFFIX = re.compile(r"(?:\s*\(\d+\)|\s*[-–—_]\s*(?:copy|kopia)(?:\s*\(\d+\))?)$", re.IGNORECASE)
_COPY_PREFIX = re.compile(r"^(?:copy of|kopia)\s", re.IGNORECASE)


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
    category says — that case is never treated as obtainable. The category decides;
    origin_assessment only counts when the model gave no category, so a game save,
    document or app data file is never flipped on a "probably_download" origin alone.
    """
    if not payload or has_personal_signal(payload):
        return None
    category = str(payload.get("category") or "")
    origin = str(payload.get("origin_assessment") or "")
    if category in _REUSABLE_CATEGORIES:
        return f"recognised {category} content: obtainable again, not personal data"
    if category in {"", "unknown"} and origin in _REUSABLE_ORIGINS:
        return f"recognised {origin} content: obtainable again, not personal data"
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
    protected_delete_threshold: float = 0.95
    near_low: float = 0.70
    near_high: float = 0.90
    old_file_years: float = 15.0
    never_delete_exts: frozenset[str] = frozenset()
    never_delete_dirs: tuple[str, ...] = ()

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
        protected_delete_threshold=float(decision.get("protected_area_delete_confidence", 0.95)),
        near_low=float(band[0]),
        near_high=float(band[1]),
        old_file_years=float(decision.get("old_file_years", 15.0)),
        never_delete_exts=frozenset(str(ext).casefold() for ext in (decision.get("never_delete_extensions") or [])),
        never_delete_dirs=tuple(str(p) for p in (decision.get("never_delete_dirs_globs") or [])),
    )


@dataclass
class DecisionContext:
    rules: RuleSet
    install_locations: list[str] = field(default_factory=list)
    driver_packages: dict[str, dict] = field(default_factory=dict)
    archive_copies: dict[str, str] = field(default_factory=dict)
    project_folders: dict[str, str] = field(default_factory=dict)
    project_roots: set[str] = field(default_factory=set)


def decide_all(records: list[FileRecord], context: DecisionContext) -> None:
    """Assign every non-directory a list, a verdict and at least one reason."""
    context.driver_packages = _recognise_driver_packages(records, context.rules)
    context.project_folders = _project_folders(records)
    context.project_roots = _project_roots(records, context.rules)
    context.archive_copies = _extracted_archive_copies(records)
    for rec in records:
        if rec.is_dir:
            rec.reasons = ["directory"]
            continue
        _decide_one(rec, context)
    _apply_duplicates(records, context)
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
    _note_kept_copies(records, context.archive_copies)


def decided_without_model(records: list[FileRecord], context: DecisionContext) -> set[str]:
    """Paths whose decision never reads the model's answer (FINAL_PLAN §2).

    Mirrors the order in _decide_one: Register 3 and the recycle bin, then driver
    packages (a model KEEP matters there, so they still go to the model), then pool A,
    then the fact rules of pool C.
    """
    context.driver_packages = _recognise_driver_packages(records, context.rules)
    context.project_folders = _project_folders(records)
    context.project_roots = _project_roots(records, context.rules)
    return {rec.path for rec in records if not rec.is_dir and _ignores_model(rec, context)}


def _ignores_model(rec: FileRecord, context: DecisionContext) -> bool:
    if rec.scan_error or rec.is_reparse_point or rec.is_offline:
        return True
    if _under_name(_rel(rec), context.rules.recycle_bin):
        return True
    if _driver_package_for(rec, context) is not None:
        return False
    if _pool_a(rec, context):
        return True
    return not _pool_b(rec, context) and _fact_rule(rec, context) is not None


def list2_blockers(rec: FileRecord, rules: RuleSet) -> list[str]:
    """Conditions that forbid List 2. Empty means every safety check passed."""
    blockers: list[str] = []
    confidence = rec.confidence if rec.confidence is not None else 0.0
    if confidence < rules.delete_threshold:
        blockers.append("confidence below 0.90")
    if is_manual_review(rec.ext, rec.magic_type) or rec.evidence.get("manual_review"):
        blockers.append(MANUAL_REVIEW_REASON)
    # A never-delete type or folder forbids List 2 whatever the model says. An
    # exact duplicate stays exempt from the type rule (owner decision 2026-12-20:
    # an identical copy of a file that stays loses nothing) but not from the
    # folder rule.
    exact = rec.evidence.get("rule") == "exact_duplicate"
    if rec.ext in rules.never_delete_exts and not exact:
        blockers.append("never-delete type")
    if _in_never_delete_dir(_rel(rec), rules):
        blockers.append("never-delete folder")
    # Build output is rebuilt from the project next to it: a protected area does not
    # hold it, and its .obj is a compiler object, not the 3D-model design type.
    build = rec.evidence.get("rule") == "build_output"
    fact = _is_fact(rec)
    if _is_personal(rec, rules) and not _is_cache_artifact(rec, rules) and not build and not exact:
        blockers.append("personal-type file")
    if (
        _in_protected_area(rec, rules)
        and not _is_cache_artifact(rec, rules)
        and not _is_paging_file(rec, rules)
        and not build
        and not _second_proof(rec, rules)
    ):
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
    if not fact:  # a fact rule never read the model's answer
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
    if not rec.ext and not rec.magic_type and rec.evidence.get("rule") != "empty_file":
        blockers.append("type was not recognised")
    return blockers


def _is_fact(rec: FileRecord) -> bool:
    """A delete candidate proved by the file itself rather than by the model."""
    evidence = rec.evidence or {}
    if evidence.get("rule") == "archive_copy":
        return evidence.get("archive_crc32") == "match"
    return evidence.get("rule") in _FACT_RULES


_VS_CACHE_DIRS = frozenset({".vs", "ipch"})  # owner decision: reviewed by hand


def _second_proof(rec: FileRecord, rules: RuleSet) -> bool:
    """Independent evidence that a file in a protected area can be obtained again.

    A protected area alone no longer forces REVIEW (owner decision 2026-12-19); it asks
    for one of: a fact rule (empty file, public certificate, program shortcut, public
    package, identical copy, verified archive copy — owner decision 2026-12-20), a valid
    Authenticode signature, or a model DELETE at or above `protected_delete_threshold`
    with no uncertainties in a folder the folder pass judged reproducible. Apart from the
    fact rules, a file the folder pass named unique, a user_content folder and the Visual
    Studio caches never qualify. Every other blocker still applies.
    """
    if _is_fact(rec):
        return True
    role = rec.evidence.get("folder_role") if isinstance(rec.evidence.get("folder_role"), dict) else {}
    if role.get("named_unique") or role.get("role") == "user_content":
        return False
    if rec.evidence.get("rule") == "signed_executable":
        return (rec.evidence.get("authenticode") or {}).get("status") == "valid"
    if any(part.casefold() in _VS_CACHE_DIRS for part in _rel(rec).split("/")[:-1]):
        return False
    ai = rec.ai or {}
    result = ai.get("result") if isinstance(ai.get("result"), dict) else {}
    try:
        confidence = float(result.get("confidence"))
    except (TypeError, ValueError):
        return False
    return (
        result.get("verdict") == "DELETE"
        and confidence >= rules.protected_delete_threshold
        and not result.get("uncertainties")
        and role.get("role") == "reproducible"
    )


def _decide_one(rec: FileRecord, context: DecisionContext) -> None:
    rules = context.rules
    rel = _rel(rec)
    rec.evidence["safety_rules_satisfied"] = False
    # Decisions are recomputed on every scan; flags from an earlier decision must not
    # survive into the reports when this one takes another path.
    rec.evidence.pop("driver_package", None)
    rec.evidence.pop("near_threshold", None)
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
        project = _build_output_of(rec, context)
        if project:
            rec.category = rec.category or "cache"
            rec.reasons = [f"rule pool A: build output of {project} next to it — rebuilt from the project"]
            rec.evidence["rule"] = "build_output"
            return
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
    if _apply_fact(rec, context):
        return
    if _apply_archive_copy(rec, context):
        return
    if _apply_executable(rec):
        return
    _apply_model(rec, rules)


def _fact_rule(rec: FileRecord, context: DecisionContext) -> str | None:
    """The rule that decides a pool C file from its own content, or None.

    An empty file has nothing to rescue — unless it is a personal type or sits in a
    project or system tree, where an empty __init__.py or marker file matters. A
    certificate is public unless the file also holds a private key. A shortcut that
    only starts a program has nothing of its own. A NuGet package signed by the
    nuget.org repository, or a Jenkins plugin naming the Jenkins project, can be
    downloaded again; a NuGet package without that signature may be a local build.
    """
    evidence = rec.evidence or {}
    if rec.size == 0 and not _is_personal(rec, context.rules) and not _location_matters(rec, context):
        return "empty_file"
    certificate = evidence.get("certificate")
    if rec.ext in _CERT_EXTS and isinstance(certificate, dict):
        return "private_key" if certificate.get("private_key") else "public_certificate"
    if _shortcut_program(rec):
        return "app_shortcut"
    package = evidence.get("package")
    if isinstance(package, dict):
        if package.get("public"):
            return "public_package"
        if package.get("kind") == "nuget":
            return "private_package"
    return None


def _shortcut_program(rec: FileRecord) -> str | None:
    """File name of the program a .lnk starts with no arguments, else None."""
    info = (rec.evidence or {}).get("shortcut")
    if rec.ext != "lnk" or not isinstance(info, dict) or str(info.get("arguments") or "").strip():
        return None
    program = str(info.get("target") or "").replace("/", "\\").rsplit("\\", 1)[-1]
    if "." not in program or program.rsplit(".", 1)[1].casefold() not in _LAUNCH_EXTS:
        return None
    return program


def _apply_fact(rec: FileRecord, context: DecisionContext) -> bool:
    rule = _fact_rule(rec, context)
    if rule is None:
        return False
    evidence = rec.evidence
    if rule == "private_key":
        rec.pool = "B"
        rec.list_ = "1"
        rec.verdict = "KEEP"
        rec.confidence = 1.0
        rec.subcategory = "KEEP_HIGH_VALUE"
        rec.category = "keys"
        rec.reasons = ["rule: certificate file that also holds a private key — a secret, keep it"]
        evidence["rule"] = rule
        return True
    if rule == "private_package":
        rec.list_ = "1"
        rec.verdict = "REVIEW"
        rec.confidence = None
        rec.subcategory = "REVIEW_POSSIBLE_VALUE"
        rec.category = rec.category or "download"
        rec.reasons = [
            (
                "NuGet package without the nuget.org repository signature — a local build or an internal feed; "
                "check that it can be obtained again"
            )
        ]
        evidence["rule"] = rule
        return True
    if rule == "empty_file":
        reason, category = "rule: empty file (0 bytes) — nothing to rescue", "empty"
    elif rule == "public_certificate":
        reason, category = "rule: public certificate without a private key — can be downloaded or exported again", "download"
    elif rule == "app_shortcut":
        reason, category = f"rule: shortcut that only starts {_shortcut_program(rec)}, with no arguments — nothing of its own", "download"
    elif evidence["package"].get("kind") == "nuget":
        reason, category = "rule: NuGet package signed by the nuget.org repository — obtainable again", "download"
    else:
        package = evidence["package"]
        label = " ".join(str(part) for part in (package.get("name"), package.get("version")) if part) or rec.name
        reason = f"rule: Jenkins plugin {label} from the Jenkins project ({package.get('url')}) — obtainable again"
        category = "download"
    rec.pool = "A"
    rec.list_ = "2"
    rec.verdict = "DELETE"
    rec.confidence = 1.0
    rec.subcategory = None
    rec.category = rec.category or category
    rec.reasons = [reason]
    evidence["rule"] = rule
    return True


def _apply_archive_copy(rec: FileRecord, context: DecisionContext) -> bool:
    """Same path and size as a member of the archive the folder was unpacked from.

    The archive is a personal type and never reaches List 2, so it still holds the
    file. A model KEEP wins; list2_blockers still runs on the result. When the content
    pass confirmed the member's CRC32 the copy is a fact; a different CRC32 means the
    file was changed after unpacking, so it is not a copy at all.
    """
    archive = context.archive_copies.get(rec.path)
    result = (rec.ai or {}).get("result") or {}
    checked = (rec.evidence or {}).get("archive_crc32")
    if archive is None or result.get("verdict") == "KEEP" or checked == "mismatch":
        return False
    verified = checked == "match"
    rec.verdict = "DELETE"
    rec.confidence = 1.0 if verified else 0.95  # path + size alone is not a checksum
    rec.list_ = "2"
    rec.subcategory = None
    what = "path, size and CRC32" if verified else "path and size"
    rec.reasons = [f"rule: same {what} as a member of {archive} next to it — the archive still holds it"]
    rec.evidence["rule"] = "archive_copy"
    return True


def archive_copy_targets(records: list[FileRecord]) -> dict[str, tuple[str, str]]:
    """File path -> (archive rel_path, member name) for files unpacked next to their archive.

    `X.zip`, `X.7z` or `X.tar` is matched against the folder `X/` beside it, and against
    its own folder when the members sit under a top folder named `X` (what "Extract
    here" gives). Path and size must agree; the content pass also compares CRC32.
    """
    places: dict[str, tuple[str, str, int]] = {}
    for rec in records:
        sizes = (rec.evidence or {}).get("archive_sizes")
        if rec.is_dir or not isinstance(sizes, dict):
            continue
        rel = rec.rel_path.replace("\\", "/")
        parent = rel.rsplit("/", 1)[0] if "/" in rel else ""
        stem = posixpath.splitext(rel)[0]
        stem = stem[:-4] if stem.casefold().endswith(".tar") else stem
        top = stem.rsplit("/", 1)[-1].casefold()
        for member, size in sizes.items():
            name = str(member).replace("\\", "/").removeprefix("./")
            places.setdefault(f"{stem}/{name}".casefold(), (rel, name, size))
            if "/" in name and name.split("/", 1)[0].casefold() == top:
                places.setdefault((f"{parent}/{name}" if parent else name).casefold(), (rel, name, size))
    targets: dict[str, tuple[str, str]] = {}
    if not places:
        return targets
    for rec in records:
        hit = None if rec.is_dir else places.get(rec.rel_path.replace("\\", "/").casefold())
        if hit is not None and hit[2] == rec.size:
            targets[rec.path] = (hit[0], hit[1])
    return targets


def _extracted_archive_copies(records: list[FileRecord]) -> dict[str, str]:
    """Map file path -> archive rel_path for files that match a member of the archive beside them."""
    return {path: archive for path, (archive, _member) in archive_copy_targets(records).items()}


def _apply_executable(rec: FileRecord) -> bool:
    """A signed program or installer package is published, not personal data (owner decision).

    .exe, .dll, .msi and .msix/.appx whose content agrees with the extension. Valid
    Authenticode signature -> List 2 candidate (still gated by list2_blockers: in a
    protected area the signature is the second proof unless the folder pass named the
    file unique or the folder holds user content; an extension mismatch still demotes
    it to REVIEW). A missing or broken signature keeps the file on REVIEW with an
    explicit reason instead of the generic "no model result". Returns False when there
    is no signature evidence, so the file keeps its usual decision path.
    """
    if SIGNABLE.get(rec.ext) != (rec.magic_type or "").casefold():
        return False
    info = (rec.evidence or {}).get("authenticode")
    if not isinstance(info, dict):
        return False
    kind = _SIGNED_KIND.get(rec.ext, "app package")
    status = str(info.get("status") or "")
    if status == "valid":
        rec.pool = "A"
        rec.verdict = "DELETE"
        rec.confidence = 1.0
        rec.list_ = "2"
        rec.subcategory = None
        rec.category = rec.category or "download"
        rec.reasons = [f"rule: {kind} with a valid Authenticode signature — published program, obtainable again"]
        rec.evidence["rule"] = "signed_executable"
        return True
    rec.list_ = "1"
    rec.verdict = "REVIEW"
    rec.subcategory = "REVIEW_POSSIBLE_VALUE"
    rec.confidence = None
    rec.category = rec.category or "download"
    rec.reasons = [f"{kind} without a valid digital signature ({status or 'unknown'}) — manual review"]
    rec.evidence["rule"] = "unsigned_executable"
    return True


def _recognise_driver_packages(records: list[FileRecord], rules: RuleSet) -> dict[str, dict]:
    """Folders that are redistributable driver packages (FINAL_PLAN.md §6, owner decision).

    Strong signature: a device-driver .inf (read from its stored content sample:
    a [Version] section with Class/ClassGuid, never autorun.inf) next to a
    .cat/.sys/.dll. Installer wrapper: an .inf plus an .exe in a folder that
    contains a strong package below it. Protected areas are never recognised.
    Only stored records are read — no source opens; without a content sample
    (fast mode) no folder is recognised.
    """
    folders: dict[str, dict] = {}
    for rec in records:
        if rec.is_dir:
            continue
        rel = _rel(rec)
        parent = rel.rsplit("/", 1)[0] if "/" in rel else ""
        if not parent:
            continue
        entry = folders.setdefault(
            parent.casefold(), {"exts": set(), "inf_samples": [], "driver_inf": False, "display": parent}
        )
        ext = (rec.ext or "").casefold()
        if ext:
            entry["exts"].add(ext)
        if ext == "inf" and rec.content_sample:
            entry["inf_samples"].append(rec.content_sample)
            if rec.name.casefold() != "autorun.inf" and _is_driver_inf(rec.content_sample):
                entry["driver_inf"] = True
    packages: dict[str, dict] = {}
    for folder, entry in folders.items():
        if _folder_protected(folder, rules):
            continue
        if entry["driver_inf"] and entry["exts"] & _DRIVER_BINARY_EXTS:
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


def _is_driver_inf(sample: str) -> bool:
    """A device-driver INF: its [Version] section names a device setup class."""
    return bool(_INF_VERSION_RE.search(sample) and _INF_DEVICE_CLASS_RE.search(sample))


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

    Personal-type files, files the model flagged as personal or wanted to KEEP,
    mismatched or manual-review files never ride along with the package — they
    keep their own, more careful decision path.
    """
    if not context.driver_packages:
        return None
    rules = context.rules
    if _is_personal(rec, rules) or rec.ext_mismatch or is_manual_review(rec.ext, rec.magic_type):
        return None
    ai = rec.ai or {}
    result = ai.get("result") if isinstance(ai.get("result"), dict) else {}
    if has_personal_signal(result) or result.get("verdict") == "KEEP":
        return None
    rel = _rel(rec).casefold()
    # Deepest recognised ancestor folder: walk up the path instead of scanning every package.
    folder = rel.rsplit("/", 1)[0] if "/" in rel else ""
    while folder:
        if folder in context.driver_packages:
            return folder, context.driver_packages[folder]
        folder = folder.rsplit("/", 1)[0] if "/" in folder else ""
    return None


def _folder_protected(folder: str, rules: RuleSet) -> bool:
    parts = [part for part in folder.casefold().split("/") if part]
    if not parts:
        return False
    if any(_name_matches(parts[0], root) for root in rules.custom_roots):
        return True
    return any(_name_matches(part, name) for part in parts for name in rules.user_folders)


def _name_matches(part: str, pattern: str) -> bool:
    """Folder-name match for protected_paths.yaml entries; globs such as "OneDrive - *" are honoured."""
    return fnmatch.fnmatchcase(part.casefold(), pattern.casefold())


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
    if ai.get("complete") is False:
        # Pass 1 was not sure and pass 2 never ran (the endpoint failed or the scan
        # was stopped, then rerun with --no-ai/--fast): an unconfirmed verdict.
        rec.list_ = "1"
        rec.verdict = "REVIEW"
        rec.subcategory = "REVIEW_UNSCANNED"
        rec.confidence = None
        rec.reasons = ["model classification unfinished (pass 2 did not run) — held for review"]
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
    blockers = list2_blockers(_preview_delete(rec), rules) if verdict == "DELETE" else []
    brake = _folder_brake(rec) if verdict == "DELETE" else None
    if brake:
        blockers.append(brake)
    if verdict == "DELETE" and not blockers and not _is_very_old(rec, rules):
        rec.verdict = "DELETE"
        rec.list_ = "2"
        rec.subcategory = None
        return
    if blockers:
        # Otherwise the report shows only the model's case for deleting a REVIEW file.
        rec.reasons.append("safety rules blocked List 2: " + "; ".join(blockers))
        # A blocked DELETE never reaches List 2, so decide_all's blocker pass would
        # not have recorded them; keep them on the evidence here too.
        rec.evidence["safety_blockers"] = blockers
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


def _folder_brake(rec: FileRecord) -> str | None:
    """A unique file or a user_content folder holds a model DELETE back.

    Outside protected areas the folder pass only ever makes a DELETE safer; inside one,
    a reproducible role is half of the second proof (see _second_proof).
    """
    role = (rec.evidence or {}).get("folder_role")
    if not isinstance(role, dict):
        return None
    if role.get("named_unique"):
        return "folder pass named this file unique"
    if role.get("role") == "user_content":
        return f"folder holds user content ({role.get('what') or 'no description'})"
    return None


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
    if _build_output_of(rec, context):
        return True
    if _is_personal(rec, rules) and not _is_cache_artifact(rec, rules):
        return False
    if not (_under_system_root(rec, rules) or _is_cache_artifact(rec, rules) or _is_paging_file(rec, rules)):
        return False
    if _is_cache_artifact(rec, rules) or _is_paging_file(rec, rules):
        return True
    return _is_system_owner(rec) or _covered_by_app(rec, context.install_locations) or _is_system_binary(rec)


def _project_folders(records: list[FileRecord]) -> dict[str, str]:
    """Folder (casefolded rel path) -> name of a project or solution file directly in it."""
    found: dict[str, str] = {}
    for rec in records:
        if not rec.is_dir and rec.ext in _PROJECT_EXTS:
            rel = _rel(rec)
            found.setdefault(rel.rsplit("/", 1)[0].casefold() if "/" in rel else "", rec.name)
    return found


def _build_output_of(rec: FileRecord, context: DecisionContext) -> str | None:
    """Project file whose build folder holds this file, or None.

    Personal-type files keep the §9.1 override (a database or photo an app wrote into
    bin/Debug may be the user's own); .obj there is a compiler object, so it counts.
    """
    if not context.project_folders:
        return None
    if rec.ext != "obj" and _is_personal(rec, context.rules):
        return None
    parts = _rel(rec).casefold().split("/")[:-1]
    for depth in range(len(parts)):
        if parts[depth] in _BUILD_DIRS:
            project = context.project_folders.get("/".join(parts[:depth]))
            if project:
                return project
    return None


def _pool_b(rec: FileRecord, context: DecisionContext) -> bool:
    rules = context.rules
    if not rec.ext or _unusual_ext(rec, rules):
        return False
    if _covered_by_app(rec, context.install_locations):
        return False
    if not _in_protected_area(rec, rules):
        return False
    # A personal-type file inside a cache/temp folder (a browser-cache PNG, an
    # INetCache GIF) is not automatically KEEP: it goes to the model path, where the
    # personal-type blocker still keeps it off List 2.
    if _in_cache_dir(rec, rules):
        return False
    if _is_cache_artifact(rec, rules):
        return False
    return _is_personal(rec, rules)


def _project_roots(records: list[FileRecord], rules: RuleSet) -> set[str]:
    """Folders (casefolded rel paths) holding a project, a solution or a git repository."""
    manifests = rules.groups.get("project_manifests", frozenset())
    roots: set[str] = set()
    for rec in records:
        rel = _rel(rec)
        parent = rel.rsplit("/", 1)[0].casefold() if "/" in rel else ""
        name = rec.name.casefold()
        if rec.is_dir:
            if name == ".git":
                roots.add(parent)
        elif rec.ext in _PROJECT_EXTS or name in manifests or name.lstrip(".") in manifests:
            roots.add(parent)
    return roots


def _location_matters(rec: FileRecord, context: DecisionContext) -> bool:
    """A file in a project, repository or system tree is needed where it is, even if empty or copied."""
    if _under_system_root(rec, context.rules):
        return True
    roots = context.project_roots
    if "" in roots:
        return True
    parts = _rel(rec).casefold().split("/")[:-1]
    return any("/".join(parts[:depth]) in roots for depth in range(1, len(parts) + 1))


def _looks_like_a_copy(name: str) -> bool:
    stem = name.rsplit(".", 1)[0] if "." in name else name
    return bool(_COPY_SUFFIX.search(stem) or _COPY_PREFIX.match(stem))


def _keep_rank(rec: FileRecord, context: DecisionContext) -> tuple:
    """Lower ranks first: KEEP, needed where it is, plain name, settled folder, older, shorter path."""
    folders = _rel(rec).casefold().split("/")[:-1]
    return (
        0 if rec.verdict == "KEEP" else 1,
        0 if _location_matters(rec, context) else 1,
        1 if _looks_like_a_copy(rec.name) else 0,
        1 if any(part in _TRANSIENT_DIRS for part in folders) else 0,
        rec.mtime if rec.mtime is not None else float("inf"),
        len(rec.rel_path),
        rec.rel_path.casefold(),
    )


def _apply_duplicates(records: list[FileRecord], context: DecisionContext) -> None:
    """One copy of identical files stays on List 1; the others go to List 2.

    Only a full SHA-256 proves two files identical (owner decision 2026-12-20): the
    content pass computes it for files that share size and quick hash. Copies in a
    project, repository or system tree stay where they are. Without a digest for every
    member (fast mode, a read error) the old quick-hash rule holds them for review.
    Empty files share every hash and are decided by the empty_file rule instead.
    """
    groups: dict[tuple[str, int], list[FileRecord]] = {}
    for rec in records:
        if rec.is_dir or not rec.quick_hash or rec.size <= 0:
            continue
        groups.setdefault((rec.quick_hash, rec.size), []).append(rec)
    for members in groups.values():
        if len(members) < 2:
            continue
        if all(rec.sha256 for rec in members):
            identical: dict[str, list[FileRecord]] = {}
            for rec in members:
                identical.setdefault(str(rec.sha256), []).append(rec)
            for copies in identical.values():
                if len(copies) > 1:
                    _keep_one_copy(copies, context)
            continue
        _hold_possible_duplicates(members, context.rules)


def _keep_one_copy(copies: list[FileRecord], context: DecisionContext) -> None:
    candidates = [rec for rec in copies if rec.list_ == "1"]
    if not candidates:
        _hold_possible_duplicates(copies, context.rules)  # all delete candidates: system duplicates only
        return
    keeper = min(candidates, key=lambda rec: _keep_rank(rec, context))
    for rec in copies:
        if rec is keeper or rec.list_ == "3" or _location_matters(rec, context):
            continue
        rec.pool = "A"
        rec.list_ = "2"
        rec.verdict = "DELETE"
        rec.confidence = 1.0
        rec.subcategory = None
        rec.dup_of = keeper.path
        rec.reasons = [f"rule: identical copy of {keeper.rel_path} (same size and SHA-256), which stays on List 1"]
        rec.evidence["rule"] = "exact_duplicate"


def _note_kept_copies(records: list[FileRecord], archive_copies: dict[str, str]) -> None:
    """Tell the kept copy, and the archive, what on List 2 relies on them, once the safety rules ran.

    A copy that a safety rule held back (a .doc stays on manual review) is not counted.
    """
    copies: dict[str, list[str]] = {}
    unpacked: dict[str, int] = {}
    for rec in records:
        if rec.list_ != "2":
            continue
        rule = (rec.evidence or {}).get("rule")
        if rule == "exact_duplicate" and rec.dup_of:
            copies.setdefault(rec.dup_of, []).append(rec.rel_path)
        elif rule == "archive_copy" and rec.path in archive_copies:
            archive = archive_copies[rec.path].casefold()
            unpacked[archive] = unpacked.get(archive, 0) + 1
    if not copies and not unpacked:
        return
    for rec in records:
        moved = copies.get(rec.path)
        if moved:
            count = len(moved)
            rec.reasons.append(
                f"kept copy: {count} identical {'copy is' if count == 1 else 'copies are'} on List 2 — rescue this one"
            )
            rec.evidence["copies_on_list_2"] = moved
        held = unpacked.get(rec.rel_path.replace("\\", "/").casefold())
        if held:
            rec.reasons.append(
                f"archive holds {held} unpacked {'file' if held == 1 else 'files'} that List 2 counts on — keep it"
            )


def _hold_possible_duplicates(members: list[FileRecord], rules: RuleSet) -> None:
    """Quick hash only: a copy of a List 1 file is held for review; a system copy may go."""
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
        return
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
    """Very old files can be unique pre-download-era material; age protects them.

    The oldest recorded timestamp counts: copying or migrating a file keeps its
    mtime but resets the NTFS creation time (ctime), so old material moved onto
    this partition must not look recent.
    """
    if rules.old_file_years <= 0:
        return False
    stamps = [stamp for stamp in (rec.mtime, rec.ctime) if stamp is not None]
    if not stamps:
        return False
    age_limit = rules.old_file_years * 365.25 * 86400
    return (time.time() - min(stamps)) >= age_limit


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
    if any(_name_matches(head, root) for root in rules.custom_roots):
        return True
    return any(_name_matches(part, folder) for part in rel.split("/") for folder in rules.user_folders)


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


def _in_never_delete_dir(rel: str, rules: RuleSet) -> bool:
    """True when the file sits below (or inside) a never-delete directory glob."""
    return any(_under_glob(rel, pattern) for pattern in rules.never_delete_dirs)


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
