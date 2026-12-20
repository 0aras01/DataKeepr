"""List 1, List 2, Register 3 and the static HTML report (FINAL_PLAN.md §10).

Every report file is written under the output directory chosen by the user.
Thumbnails are small JPEG copies created there; the source image is only read.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from jinja2 import Environment
from markupsafe import Markup, escape

from .db import Database
from .inventory import write_inventory
from .scanner import open_read_only

_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Partition Auditor report</title>
<style>
body { font-family: sans-serif; margin: 2rem; }
table { border-collapse: collapse; width: 100%; margin-bottom: 2rem; }
th, td { border: 1px solid #ccc; padding: 0.3rem 0.5rem; vertical-align: top; }
th { cursor: pointer; background: #f4f4f4; }
img.thumb { max-width: 120px; max-height: 80px; }
</style>
</head>
<body>
<h1>Partition Auditor</h1>
<p>{{ headline }}</p>
{% if ai_warning %}<p><strong>{{ ai_warning }}</strong></p>{% endif %}
<p>Source <code>{{ source }}</code>. Nothing on that partition was modified.</p>
<ul>
<li>List 1 KEEP / REVIEW: {{ counts["1"] }}</li>
<li>List 2 DELETE_CANDIDATE: {{ counts["2"] }}</li>
<li>Register 3 UNSCANNED: {{ counts["3"] }}</li>
<li>Near the 90% line (not deletion candidates): {{ near|length }}</li>
</ul>
<h2>List 1 — KEEP / REVIEW</h2>
{% if keep_omitted %}
<p>Showing the first 500 of {{ counts["1"] }} files. {{ keep_omitted }} more are in keep_review.md, files.csv and the database.</p>
{% endif %}
{{ table(keep) }}
<h2>List 2 — DELETE_CANDIDATE</h2>
<p>Shown only when every safety rule holds and confidence is at least 90%.</p>
{{ table(delete) }}
<h2>Register 3 — UNSCANNED / ERRORS</h2>
{{ table(unscanned) }}
<h2>Near threshold</h2>
{{ table(near) }}
<script>
document.querySelectorAll("th").forEach(function (th) {
  th.addEventListener("click", function () {
    var table = th.closest("table");
    var index = Array.prototype.indexOf.call(th.parentNode.children, th);
    var rows = Array.prototype.slice.call(table.tBodies[0].rows);
    rows.sort(function (a, b) {
      return a.cells[index].innerText.localeCompare(b.cells[index].innerText, undefined, {numeric: true});
    });
    rows.forEach(function (row) { table.tBodies[0].appendChild(row); });
  });
});
</script>
</body>
</html>
"""


def write_decision_reports(
    records,
    output: Path,
    *,
    source: str,
    rules_note: str,
    compact: bool = False,
    owner: dict[str, str] | None = None,
) -> None:
    """Write the plan's Markdown, JSON and HTML reports under `output`.

    `compact=True` skips thumbnails and writes one-line List entries (fast mode).
    `owner` maps a path to the owner's "keep" or "discard"; List 1 entries show it.
    """
    output.mkdir(parents=True, exist_ok=True)
    files = [rec for rec in records if not rec.is_dir]
    keep = [rec for rec in files if rec.list_ == "1"]
    delete = [rec for rec in files if rec.list_ == "2"]
    unscanned = [rec for rec in files if rec.list_ == "3"]
    near = [rec for rec in files if rec.evidence.get("near_threshold") and rec.list_ != "2"]
    thumbs: dict[str, str] = {} if compact else _thumbnails(keep, output)
    _markdown_list(output / "keep_review.md", "List 1 — KEEP / REVIEW", keep, thumbs, compact=compact, owner=owner)
    _markdown_list(
        output / "delete_candidates_over_90.md",
        "List 2 — DELETE_CANDIDATE (> 90%)",
        delete,
        {},
        compact=compact,
    )
    _markdown_list(
        output / "unscanned_and_errors.md",
        "Register 3 — UNSCANNED / ERRORS",
        unscanned,
        {},
        compact=compact,
    )
    _markdown_list(
        output / "near_threshold_70_90.md",
        "Near threshold (not deletion candidates)",
        near,
        {},
        compact=compact,
    )
    _duplicates(output / "duplicate_groups.md", files)
    packages: dict[str, dict] = {}
    for rec in files:
        info = rec.evidence.get("driver_package")
        if info and rec.list_ == "2":
            entry = packages.setdefault(
                info["folder"],
                {
                    "vendor": info.get("vendor", ""),
                    "class": info.get("class", ""),
                    "folder_display": info.get("folder_display", ""),
                    "files": 0,
                    "bytes": 0,
                },
            )
            entry["files"] += 1
            entry["bytes"] += rec.size or 0
    _driver_packages_report(output / "driver_packages.md", packages)
    ai_unreachable = sum(1 for rec in files if (rec.ai or {}).get("error") == "unreachable")
    ai_invalid = sum(
        1 for rec in files if (rec.ai or {}).get("valid") is False and not (rec.ai or {}).get("error")
    )
    ai_warning = ""
    if ai_unreachable or ai_invalid:
        ai_warning = (
            f"Warning: the model could not classify {ai_unreachable + ai_invalid} files "
            f"({ai_unreachable} unreachable endpoint, {ai_invalid} invalid responses). They stay REVIEW"
            # A resume asks the model again only about files it could not reach;
            # an invalid answer is stored as final.
            + (" — resume the scan with the endpoint running to classify the unreachable ones." if ai_unreachable else ".")
        )
    counts = {"1": len(keep), "2": len(delete), "3": len(unscanned)}
    marked = {
        name: sum(1 for rec in files if (owner or {}).get(rec.path) == decision)
        for name, decision in (("keep", "keep"), ("not_needed", "discard"))
    }
    headline = (
        f"{counts['1']} files to rescue or review, {counts['2']} deletion candidates above 90%, "
        f"{counts['3']} unscanned or unreadable."
    )
    if ai_warning:
        headline += " " + ai_warning
    (output / "report.md").write_text(
        "\n".join(
            [
                "# Partition Auditor",
                "",
                headline,
                "",
                f"- Source: `{source}`",
                f"- Rules: {rules_note}",
                f"- Marked by the owner: {marked['keep']} keep, {marked['not_needed']} not needed",
                (
                    f"- Driver package folders recognised: {len(packages)} "
                    "(whole folders proposed for deletion, see driver_packages.md)"
                    if packages
                    else "- Driver package folders recognised: 0"
                ),
                (
                    "- Model confidence and safety-rule satisfaction are separate. "
                    "List 2 requires both confidence ≥ 0.90 and every safety rule."
                ),
                "",
            ]
        ),
        encoding="utf-8",
    )
    (output / "summary.json").write_text(
        json.dumps(
            {
                "headline": headline,
                "counts": counts,
                "near_threshold": len(near),
                "owner": marked,
                "compact": compact,
                "driver_packages": len(packages),
                "ai": {"unreachable": ai_unreachable, "invalid": ai_invalid},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (output / "scan_config.json").write_text(
        json.dumps(
            {
                "source": source,
                "rules": rules_note,
                "delete_requires_confidence": 0.90,
                "compact": compact,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    env = Environment(autoescape=True)
    env.globals["table"] = lambda rows: Markup(_html_table(rows, thumbs, compact=compact))
    html = env.from_string(_HTML).render(
        headline=headline,
        ai_warning=ai_warning,
        source=source,
        counts=counts,
        keep=keep if not compact else keep[:500],
        keep_omitted=0 if not compact else max(0, len(keep) - 500),
        delete=delete,
        unscanned=unscanned,
        near=near,
    )
    (output / "report.html").write_text(html, encoding="utf-8")


def rebuild_reports(out: Path | str) -> None:
    """Write the reports again from the database, with the owner's decisions.

    The source is only read, for the thumbnails; one that is gone just has none.
    """
    out = Path(out)
    with Database(out / "database" / "file_audit.sqlite") as db:
        records = list(db.iter_files())
        owner = {path: item["decision"] for path, item in db.owner_decisions().items()}
        source = db.get_meta("source_root") or ""
        write_decision_reports(records, out, source=source, rules_note="rules/*.yaml", compact=False, owner=owner)
        write_inventory(db, out, source=source, status="complete")


def _markdown_list(
    path: Path,
    title: str,
    records,
    thumbs: dict[str, str],
    *,
    compact: bool = False,
    owner: dict[str, str] | None = None,
) -> None:
    lines = [f"# {title}", "", f"{len(records)} files.", ""]
    if compact:
        lines.append("| Path | Type | Size | Reason |")
        lines.append("| --- | --- | --- | --- |")
        for rec in records:
            reason = "; ".join(rec.reasons).replace("|", "/")
            kind = (rec.magic_type or rec.ext or "unknown").replace("|", "/")
            lines.append(f"| `{rec.path}` | {kind} | {rec.size} | {reason} |")
        lines.append("")
        path.write_text("\n".join(lines), encoding="utf-8")
        return
    for rec in records:
        reason = "; ".join(rec.reasons)
        safety = rec.evidence.get("safety_rules_satisfied")
        lines.append(f"## `{rec.path}`")
        lines.append("")
        lines.append(f"- Type: {rec.magic_type or rec.ext or 'unknown'}  ")
        lines.append(f"- Size: {rec.size}  ")
        lines.append(f"- Category: {rec.category or ''}  ")
        lines.append(f"- Subcategory: {rec.subcategory or ''}  ")
        lines.append(f"- Confidence: {'' if rec.confidence is None else rec.confidence}  ")
        lines.append(f"- Safety rules satisfied: {safety}  ")
        lines.append(f"- Extraction: {rec.extraction_status}  ")
        lines.append(f"- SHA-256: {rec.sha256 or ''}  ")
        lines.append(f"- Reason: {reason}  ")
        if owner and rec.path in owner:
            lines.append(f"- Owner: {'keep' if owner[rec.path] == 'keep' else 'not needed'}  ")
        if rec.dup_of:
            lines.append(f"- Duplicate of: `{rec.dup_of}`  ")
        if rec.path in thumbs:
            lines.append(f"- Thumbnail: `{thumbs[rec.path]}`  ")
        if rec.summary:
            lines.append("")
            lines.append(rec.summary)
        lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def _driver_packages_report(path: Path, packages: dict[str, dict]) -> None:
    lines = [
        "# Driver packages",
        "",
        (
            "Folders recognised as redistributable driver packages (a device-driver .inf with a [Version] "
            "Class next to .cat/.sys/.dll, or an installer wrapper above one). Every non-personal file "
            "inside is a List 2 candidate; personal-type files and files the model wants to keep follow "
            "their own review path. Nothing is deleted automatically."
        ),
        "",
    ]
    if not packages:
        lines.append("No driver packages recognised.")
    for folder, info in sorted(packages.items()):
        vendor = info["vendor"] or "unknown vendor"
        device_class = f", class {info['class']}" if info.get("class") else ""
        display = info.get("folder_display") or folder
        lines.append(f"## `{display}`")
        lines.append("")
        lines.append(f"- Vendor: {vendor}{device_class}  ")
        lines.append(f"- Files proposed for deletion: {info['files']}  ")
        lines.append(f"- Total size: {info['bytes']} bytes  ")
        lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def _duplicates(path: Path, records) -> None:
    groups: dict[str, list] = {}
    for rec in records:
        if rec.quick_hash and rec.dup_of:
            groups.setdefault(rec.quick_hash, []).append(rec)
    lines = ["# Duplicate groups", ""]
    if not groups:
        lines.append("No duplicate groups.")
    for digest, members in groups.items():
        lines.append(f"## `{digest}`")
        lines.append("")
        for rec in members:
            lines.append(f"- `{rec.path}` → {rec.subcategory or rec.list_} (of `{rec.dup_of}`)")
        lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def _html_table(records, thumbs: dict[str, str], *, compact: bool = False) -> str:
    if compact:
        header = (
            "<table><thead><tr><th>Path</th><th>Type</th><th>Size</th>"
            "<th>Reason</th></tr></thead><tbody>"
        )
    else:
        header = (
            "<table><thead><tr><th>Preview</th><th>Path</th><th>Type</th><th>Size</th><th>Category</th>"
            "<th>Confidence</th><th>Safety rules</th><th>Reason</th></tr></thead><tbody>"
        )
    rows = [header]
    for rec in records:
        if compact:
            rows.append(
                "<tr>"
                f"<td>{escape(rec.path)}</td>"
                f"<td>{escape(rec.magic_type or rec.ext or '')}</td>"
                f"<td>{rec.size}</td>"
                f"<td>{escape('; '.join(rec.reasons))}</td>"
                "</tr>"
            )
            continue
        thumb = thumbs.get(rec.path)
        preview = f'<img class="thumb" alt="" src="{escape(thumb)}">' if thumb else ""
        confidence = "" if rec.confidence is None else f"{rec.confidence:.2f}"
        rows.append(
            "<tr>"
            f"<td>{preview}</td>"
            f"<td>{escape(rec.path)}</td>"
            f"<td>{escape(rec.magic_type or rec.ext or '')}</td>"
            f"<td>{rec.size}</td>"
            f"<td>{escape(rec.category or '')}</td>"
            f"<td>{confidence}</td>"
            f"<td>{escape(str(rec.evidence.get('safety_rules_satisfied')))}</td>"
            f"<td>{escape('; '.join(rec.reasons))}</td>"
            "</tr>"
        )
    rows.append("</tbody></table>")
    return "".join(rows)


def _thumbnails(records, output: Path) -> dict[str, str]:
    """Write a few small previews under the output directory. Failures are skipped."""
    from PIL import Image

    dest_dir = output / "thumbnails"
    written: dict[str, str] = {}
    for rec in records:
        if len(written) >= 200:
            break
        if rec.magic_type not in {"jpeg", "png"} and rec.ext not in {"jpg", "jpeg", "png"}:
            continue
        if rec.size > 20_000_000:
            continue
        name = hashlib.sha256(rec.path.encode("utf-8")).hexdigest()[:16] + ".jpg"
        dest = dest_dir / name
        try:
            with open_read_only(rec.path) as handle:
                image = Image.open(handle)
                image.thumbnail((160, 160))
                rgb = image.convert("RGB")
            dest_dir.mkdir(parents=True, exist_ok=True)
            rgb.save(dest, "JPEG")
        except OSError:
            continue
        written[rec.path] = f"thumbnails/{name}"
    return written
