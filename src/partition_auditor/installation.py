"""Build the application map and download list after a scan, and write them under the output path."""

from __future__ import annotations

from pathlib import Path

from .browser_history import DownloadRecord, is_history_file, read_history
from .db import Database
from .registry_map import InstalledApp, SharedDll, is_app_hive, is_parse_error, parse_hive_file

_UNREAD = {"UNSCANNED_ACCESS_DENIED", "UNSCANNED_READ_ERROR", "UNSCANNED_REPARSE_POINT", "UNSCANNED_UNSUPPORTED"}


def write_installation(db: Database, output: Path) -> Path:
    """Read hives and browser history that the scan already listed. Writes only under `output`."""
    apps: list[InstalledApp] = []
    shared: list[SharedDll] = []
    downloads: list[DownloadRecord] = []
    issues: list[tuple[str, str, str]] = []
    for rec in db.iter_files():
        if rec.is_dir or rec.is_reparse_point:
            continue
        interesting = is_app_hive(rec.rel_path) or is_history_file(rec.rel_path)
        if not interesting:
            continue
        if rec.scan_error in _UNREAD:
            issues.append((("hive" if is_app_hive(rec.rel_path) else "history"), rec.path, rec.scan_error))
            continue
        if is_app_hive(rec.rel_path):
            try:
                found_apps, found_shared = parse_hive_file(rec.path, hive_label=rec.rel_path)
            except Exception as exc:
                if not is_parse_error(exc):
                    raise
                issues.append(("hive", rec.path, str(exc)))
                continue
            apps.extend(found_apps)
            shared.extend(found_shared)
        else:
            rows, issue = read_history(rec.path)
            downloads.extend(rows)
            if issue:
                issues.append(("history", rec.path, issue))
    db.replace_installation(apps, shared, downloads, issues)
    report = output / "registry_map.md"
    report.write_text(_markdown(apps, shared, downloads, issues), encoding="utf-8")
    return report


def _markdown(apps, shared, downloads, issues) -> str:
    lines = [
        "# Application map",
        "",
        "Parsed from offline hives and browser history. Nothing on the source was modified.",
        "An application missing from this list is not evidence that its files can be deleted.",
        "",
        f"- Applications: {len(apps)}",
        f"- Shared DLLs: {len(shared)}",
        f"- Downloads: {len(downloads)}",
        f"- Errors: {len(issues)}",
        "",
        "## Errors",
        "",
        "| Kind | Path | Message |",
        "| --- | --- | --- |",
    ]
    if issues:
        for kind, path, message in issues:
            lines.append(f"| {kind} | `{_cell(path)}` | {_cell(message)} |")
    else:
        lines.append("| | | none |")
    lines.extend(
        [
            "",
            "## Applications",
            "",
            "| Name | Version | Publisher | Install location | Hive |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for app in apps:
        lines.append(
            f"| {_cell(app.name)} | {_cell(app.version or '')} | {_cell(app.publisher or '')} | "
            f"`{_cell(app.install_location or '')}` | `{_cell(app.hive)}` |"
        )
    lines.extend(["", "## Downloads", "", "| Target | URL | Source |", "| --- | --- | --- |"])
    for item in downloads:
        lines.append(f"| `{_cell(item.target_path or '')}` | {_cell(item.url or '')} | `{_cell(item.source_path)}` |")
    lines.append("")
    return "\n".join(lines)


def _cell(value: str) -> str:
    return value.replace("|", "\\|").replace("`", "'")
