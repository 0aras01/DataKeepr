"""Build and check a 7-Zip archive of the kept files.

7-Zip is only ever run as `a` into a NEW archive, `t` and `l`. Never -sdel, u, d or rn:
the source files are only read.
"""

from __future__ import annotations

import re
import subprocess
import threading
from collections.abc import Callable
from pathlib import Path

from .content import parse_7z_listing

LEVELS = {"store": "-mx=0", "fast": "-mx=1", "normal": "-mx=5"}
MANIFEST_NAME = "_partition_auditor_export.csv"
STOPPED_EXIT_CODE = 255
_VOLUME = re.compile(r"\d{1,6}[kmg]", re.IGNORECASE)
_PERCENT = re.compile(r"(\d{1,3})%")
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_STDERR_TAIL = 2000


def check_options(level: str, volume_size: str | None) -> None:
    """ValueError for a compression level or volume size 7-Zip would get wrong."""
    if level not in LEVELS:
        raise ValueError(f"compression must be one of {', '.join(LEVELS)}")
    if volume_size and not _VOLUME.fullmatch(volume_size):
        raise ValueError("volume size is a number with k, m or g, for example 4g")


def archive_command(
    exe: str,
    archive: Path,
    list_file: Path,
    work_dir: Path,
    *,
    level: str = "fast",
    volume_size: str | None = None,
    keep_access_time: bool = False,
) -> list[str]:
    """`7z a` for a new archive. Never -sdel, u, d or rn: the source is only read."""
    check_options(level, volume_size)
    command = [exe, "a", "-t7z", LEVELS[level], "-ms=off", "-mmt=on", "-scsUTF-8", "-bso0", "-bsp1", f"-w{work_dir}"]
    if keep_access_time:
        command.append("-ssp")
    if volume_size:
        command.append(f"-v{volume_size}")
    return command + [str(archive), f"@{list_file}"]


def knows_keep_access_time(exe: str, work_dir: Path) -> bool:
    """True when this 7-Zip accepts -ssp (it leaves the source files' access time alone).

    Runs `7z a -ssp` on a one-byte probe file in work_dir; exit code 7 means an unknown switch.
    Both files are deleted afterwards.
    """
    probe = Path(work_dir) / ".ssp_probe.txt"
    archive = Path(work_dir) / ".ssp_probe.7z"
    try:
        probe.write_bytes(b"x")
        done = subprocess.run(
            [exe, "a", "-t7z", "-ssp", "-bso0", "-bsp0", str(archive), str(probe)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=60,
            check=False,
            creationflags=_NO_WINDOW,
        )
        return done.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False
    finally:
        for leftover in (probe, archive):
            leftover.unlink(missing_ok=True)


def run_archive(
    command: list[str], cwd: Path, on_progress: Callable[[int], None], stop: threading.Event
) -> tuple[int, str]:
    """Run the command with cwd as working directory; (exit code, last 2000 characters of stderr).

    on_progress gets the percentage 7-Zip prints. When stop is set the process is terminated
    and the exit code is 255.
    """
    process = subprocess.Popen(
        command,
        cwd=str(cwd),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        creationflags=_NO_WINDOW,
    )
    errors: list[bytes] = []
    stopped = threading.Event()
    done = threading.Event()

    def read_stderr() -> None:
        errors.append(process.stderr.read())

    def watch_stop() -> None:
        while not done.is_set():
            if stop.wait(0.1):
                if process.poll() is None:
                    stopped.set()
                    process.terminate()
                return

    readers = [threading.Thread(target=read_stderr, daemon=True), threading.Thread(target=watch_stop, daemon=True)]
    for reader in readers:
        reader.start()
    try:
        while chunk := process.stdout.read1(4096):
            found = _PERCENT.findall(chunk.decode("utf-8", "replace"))
            if found:
                on_progress(min(int(found[-1]), 100))
        process.wait()
    finally:
        done.set()
        if process.poll() is None:
            process.kill()
            process.wait()
        readers[0].join(timeout=5)
        process.stdout.close()
        process.stderr.close()
    tail = b"".join(errors).decode("utf-8", "replace")[-_STDERR_TAIL:]
    return (STOPPED_EXIT_CODE if stopped.is_set() else process.returncode), tail


def compare_listing(expected: dict[str, int], found: dict[str, int]) -> list[dict]:
    """Failures for files missing from the archive; 'changed' for a size that differs from the audit."""
    problems = []
    for rel, size in expected.items():
        if rel not in found:
            problems.append({"rel_path": rel, "status": "failed", "error": "not in the archive: 7-Zip could not read it"})
        elif found[rel] != size:
            problems.append(
                {
                    "rel_path": rel,
                    "status": "changed",
                    "error": f"{found[rel]} bytes in the archive, {size} in the audit: changed since the scan",
                }
            )
    return problems


def _run(command: list[str], timeout: float | None) -> subprocess.CompletedProcess:
    return subprocess.run(
        command,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout,
        check=False,
        creationflags=_NO_WINDOW,
    )


def verify_archive(exe: str, archive: Path, expected: dict[str, int]) -> tuple[list[dict], str | None]:
    """(failures, fatal error). `7z t`, then the listing compared with the plan.

    For an archive in volumes pass the first one (.7z.001). The manifest is left out of the
    comparison. A failed test or an unreadable listing gives ([], message).
    """
    try:
        tested = _run([exe, "t", "-bso0", "-bsp0", "--", str(archive)], None)
        if tested.returncode != 0:
            tail = tested.stderr.decode("utf-8", "replace")[-_STDERR_TAIL:].strip()
            return [], f"7z t failed with exit code {tested.returncode}: {tail}"
        listed = _run([exe, "l", "-slt", "-ba", "-sccUTF-8", "--", str(archive)], None)
    except OSError as error:
        return [], f"7-Zip could not be run: {error}"
    if listed.returncode != 0:
        tail = listed.stderr.decode("utf-8", "replace")[-_STDERR_TAIL:].strip()
        return [], f"7z l failed with exit code {listed.returncode}: {tail}"
    found = {
        path: size
        for path, size, _crc in parse_7z_listing(listed.stdout.decode("utf-8", "replace"))
        if path != MANIFEST_NAME
    }
    return compare_listing(expected, found), None
