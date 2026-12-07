"""Stage-1 inventory export. Files are written only under the output directory."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from .db import Database

_COLUMNS = (
    "path",
    "rel_path",
    "name",
    "ext",
    "is_dir",
    "size",
    "magic_type",
    "ext_mismatch",
    "entropy",
    "quick_hash",
    "sha256",
    "scan_error",
    "extraction_status",
    "content_sample",
    "file_id",
    "hard_links",
    "owner_sid",
    "zone_id",
    "zone_host",
    "ads_names",
    "verdict",
    "list_",
    "confidence",
    "subcategory",
    "reasons",
)


def write_inventory(db: Database, output: Path, *, source: str, status: str) -> tuple[Path, Path, Path]:
    """Write files.csv, inventory.md and logs/scan.log. Returns those three paths."""
    output.mkdir(parents=True, exist_ok=True)
    records = list(db.iter_files())
    csv_path = output / "files.csv"
    md_path = output / "inventory.md"
    log_path = output / "logs" / "scan.log"
    _write_csv(csv_path, records)
    _write_markdown(md_path, records, source=source, status=status)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    files = sum(1 for rec in records if not rec.is_dir)
    directories = sum(1 for rec in records if rec.is_dir)
    errors = sum(1 for rec in records if rec.scan_error)
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(f"status={status} source={source} files={files} directories={directories} errors={errors}\n")
    return csv_path, md_path, log_path


def _write_csv(path: Path, records: list) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=_COLUMNS)
        writer.writeheader()
        for rec in records:
            writer.writerow({column: _csv_value(rec, column) for column in _COLUMNS})


def _csv_value(rec, column: str):
    if column in {"ads_names", "reasons"}:
        return json.dumps(rec.ads_names, ensure_ascii=False)
    value = getattr(rec, column)
    if isinstance(value, bool):
        return int(value)
    return "" if value is None else value


def _write_markdown(path: Path, records: list, *, source: str, status: str) -> None:
    files = [rec for rec in records if not rec.is_dir]
    directories = [rec for rec in records if rec.is_dir]
    errors = [rec for rec in records if rec.scan_error]
    lines = [
        "# Partition inventory",
        "",
        f"- Source: `{source}`",
        f"- Status: {status}",
        f"- Files: {len(files)}",
        f"- Directories: {len(directories)}",
        f"- Errors: {len(errors)}",
        "",
        "Nothing on the source was modified. This is an inventory, not a delete list.",
        "",
        "## Errors",
        "",
        "| Path | Error |",
        "| --- | --- |",
    ]
    if errors:
        for rec in errors:
            lines.append(f"| `{_cell(rec.path)}` | {rec.scan_error} |")
    else:
        lines.append("| | none |")
    lines.extend(["", "## Entries", "", "| Path | Name | Size | Magic | Error |", "| --- | --- | --- | --- | --- |"])
    for rec in records:
        lines.append(
            f"| `{_cell(rec.rel_path)}` | `{_cell(rec.name)}` | {rec.size} | {rec.magic_type or ''} | {rec.scan_error or ''} |"
        )
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def _cell(value: str) -> str:
    return value.replace("|", "\\|").replace("`", "'")
