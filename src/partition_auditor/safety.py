"""Placement checks. The scan never writes under the source root (FINAL_PLAN.md §2)."""

from __future__ import annotations

import os
from pathlib import Path


class ScanSourceError(ValueError):
    """The source path is missing or is not a directory."""


class OutputInsideSource(ValueError):
    """The output directory is the scanned root or a path inside it."""


def is_same_or_inside(path: str, root: str, *, sep: str = os.sep, casefold: bool = False) -> bool:
    """True when `path` is `root` or a descendant of it.

    Comparison is lexical on already-resolved paths. A sibling whose name only
    starts with the root name (`/data/part2` vs `/data/part`) is not inside.
    """
    if casefold:
        path = path.casefold()
        root = root.casefold()
    path = path.rstrip(sep)
    root = root.rstrip(sep)
    if path == root:
        return True
    return path.startswith(root + sep)


def assert_output_outside_source(source: Path | str, output: Path | str) -> None:
    """Reject a scan whose results would land on the scanned partition.

    Both paths are resolved so a symlink cannot point the output back inside
    the source. This function does not create either path.
    """
    source_path = Path(source).expanduser()
    try:
        source_real = source_path.resolve(strict=True)
    except FileNotFoundError as exc:
        raise ScanSourceError(f"source does not exist: {source}") from exc
    if not source_real.is_dir():
        raise ScanSourceError(f"source is not a directory: {source}")

    output_real = Path(output).expanduser().resolve(strict=False)
    if is_same_or_inside(str(output_real), str(source_real), casefold=(os.name == "nt")):
        raise OutputInsideSource(
            f"output {output} resolves inside the scanned root {source_real}; choose a directory on another disk"
        )
