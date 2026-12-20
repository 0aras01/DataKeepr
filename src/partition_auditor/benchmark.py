"""Time one scan. A given source is only read. A generated tree is deleted afterwards."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import time
from pathlib import Path

from .controller import run_scan
from .db import Database


def run_benchmark(
    output: Path | str,
    *,
    source: Path | str | None = None,
    files: int = 200,
    mode: str = "fast",
) -> dict:
    """Scan `source`, or a temporary tree of `files` text files, and record timings.

    The temporary tree is removed even when the scan fails. A caller-supplied
    source is never created, deleted, or otherwise written.
    """
    if mode not in {"fast", "full"}:
        raise ValueError("mode must be 'fast' or 'full'")
    if source is None and files < 1:
        raise ValueError("files must be at least 1")
    created: Path | None = None
    try:
        scan_source: Path | str = source if source is not None else ""
        if source is None:
            created = _synthetic_tree(files)
            scan_source = created
        started = time.perf_counter()
        summary = run_scan(
            scan_source,
            output,
            resume=False,
            enable_ai=False,
            mode=mode,
            sha256_mode="lists",
        )
        elapsed = time.perf_counter() - started
        result = {
            "files": summary.files,
            "directories": summary.directories,
            "errors": summary.errors,
            "seconds": round(elapsed, 4),
            "files_per_s": round(summary.files / elapsed, 1) if elapsed else 0.0,
            "mode": mode,
            "phase_timings": _phase_timings(summary.database),
            "peak_memory_mb": _peak_memory_mb(),
            "database": summary.database,
            "source": "generated" if created is not None else str(source),
        }
        Path(output, "benchmark.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        return result
    finally:
        if created is not None:
            shutil.rmtree(created, ignore_errors=True)


def format_benchmark(result: dict) -> str:
    lines = [
        f"files: {result['files']}",
        f"directories: {result['directories']}",
        f"errors: {result['errors']}",
        f"seconds: {result['seconds']:.3f}",
        f"files_per_s: {result['files_per_s']:.1f}",
        f"mode: {result['mode']}",
    ]
    for name, seconds in result["phase_timings"].items():
        lines.append(f"phase {name}: {float(seconds):.3f}s")
    peak = result.get("peak_memory_mb")
    lines.append(f"peak_memory_mb: {peak:.1f}" if peak is not None else "peak_memory_mb: unknown")
    lines.append(f"database: {result['database']}")
    return "\n".join(lines)


def _peak_memory_mb() -> float | None:
    """Peak working set of this process on Windows, max RSS elsewhere; None when unknown."""
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
                (name, ctypes.c_size_t)
                for name in (
                    "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage",
                    "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage",
                )
            ]

        current = ctypes.windll.kernel32.GetCurrentProcess
        current.restype = wintypes.HANDLE
        info = ctypes.windll.psapi.GetProcessMemoryInfo
        info.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
        counters = Counters(cb=ctypes.sizeof(Counters))
        if not info(current(), ctypes.byref(counters), counters.cb):
            return None
        return round(counters.PeakWorkingSetSize / 2**20, 1)
    import resource

    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return round(peak / (2**20 if sys.platform == "darwin" else 2**10), 1)


def _synthetic_tree(count: int) -> Path:
    root = Path(tempfile.mkdtemp(prefix="partition-auditor-bench-"))
    for index in range(count):
        folder = root / f"bucket{index // 100}"
        folder.mkdir(exist_ok=True)
        (folder / f"file{index}.txt").write_text("x", encoding="utf-8")
    return root


def _phase_timings(database: str) -> dict:
    db = Database(database)
    db.open()
    try:
        raw = db.get_meta("phase_timings_json") or "{}"
    finally:
        db.close()
    data = json.loads(raw)
    return data if isinstance(data, dict) else {}
