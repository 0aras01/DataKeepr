# Export of Kept Files Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Save the files worth keeping in one action, either into a folder or into a 7-Zip archive. The export runs in the background, survives closing the page, checks free space first, and verifies the result.

**Architecture:**
- A new module `export.py` picks the files, checks space, and runs one export at a time in a background thread, like `ScanSession` does for scans.
- The folder target reuses `copy_keep._copy_one` (SHA-256 check, timestamps, skip identical files).
- The archive target is a new module `export_7z.py`. It writes a UTF-8 list file and runs `7z a` with the source root as working directory, so the archive keeps the audit's relative paths. It then verifies the archive with `7z t` and a `7z l -slt` listing compared with the plan.
- The CLI and the page both drive the same job.

**Tech Stack:** Python 3.12 stdlib (`subprocess`, `threading`, `shutil`, `csv`), the installed 7-Zip command line (19.00 on this machine), pytest, ruff.

**Status:** proposal, 2026-12-20. The tasks are numbered so the owner can pick; nothing is implemented. Tests are given in full; implementation code is given where the change is short and fixed, otherwise as signatures plus the behaviour the tests pin down.

---

## What exists today

- **`copy_keep.copy_selected(out, destination, paths)`** copies the given files to `destination/<rel_path>`:
  - it reads the source through `open_read_only`;
  - it keeps the access and modified times;
  - it checks each copy with SHA-256;
  - it skips files already identical at the destination, so a rerun resumes;
  - it refuses a destination inside the source;
  - at the end it writes `copy_manifest.json` (replaced each run) and appends to `copy_log.csv` under the audit folder.
- **The "Copy selected" button** posts every selected path to `/api/copy`. The copy runs inside that HTTP request and streams NDJSON progress. Closing the tab stops it at the next progress line, and then no manifest or log is written for that run.
- **7-Zip is used only to list `.7z` archives** in the content pass (`content.run_7z_list`, `7z l -slt -ba`).

## Checked on this machine (2026-12-20, 7-Zip 19.00 x64)

- **Paths:** `7z a -scsUTF-8 @list.txt`, run with the source root as working directory, keeps Polish names and relative paths of 507 characters. `7z t` and `7z l -slt` then pass.
- **Manifest:** an absolute path in the list file (the manifest in the work folder) is stored at the archive root under its file name. The manifest can therefore go into the archive in the same pass.
- **`-ssp` is unknown in 19.00** ("Unknown switch"). This is the switch that leaves the source files' last-access time alone. The scan itself cannot prevent access-time updates on Windows either (`O_NOATIME` exists only on Linux), so 7-Zip reading the files is no worse than the scan. Use `-ssp` when the installed 7-Zip knows it.
- **Password:**
  - `7z a -p -mhe=on` reads the password from stdin, and the archive opens with that password;
  - `7z t -p` does not take it from stdin (wrong password).
  
  The test step of an encrypted archive therefore needs `-p<password>` on its command line. This is why the password is optional and comes last (Task 7).

## Decisions (recommended defaults; the owner may change them)

1. **What is exported by default:** List 1 (KEEP and REVIEW) without the files the owner marked "not needed", plus every file the owner marked "keep".
   - Other choices: KEEP only, or exactly the selected files. The page resolves the current filter into paths, as the copy button does today.
   - Owner marks come from the UX plan's Task 2. Without them the default is simply List 1.
2. **Archive:** `.7z`, LZMA2, compression "fast" (`-mx=1`), non-solid (`-ms=off`).
   - Photos and videos barely compress, and fast is several times quicker than normal.
   - Non-solid means damage to one part of the archive loses one file, not a whole block. The cost is a few percent of size on documents.
   - "normal" (`-mx=5`) and "store" (`-mx=0`) are offered.
3. **Archive naming:**
   - one new archive per export, `partition-audit-YYYYMMDD-HHMMSS.7z`;
   - never overwritten, never updated;
   - a stopped archive export is deleted and starts again; a folder export resumes.
4. **Volumes:** optional `-v<size>`, for example `4g` for a FAT32 stick.
5. **Verification:**
   - Folder: SHA-256 per copy, as today.
   - Archive: `7z t`, then the listing is compared with the plan. A file missing from the archive is failed. A file whose size differs from the audit is marked "changed since the scan".
6. **Safety:**
   - The source is only read.
   - The 7-Zip command is always `a` on a new archive. It never has `-sdel`, `u`, `d` or `rn`.
   - The archive and 7-Zip's work folder (`-w`) are at the destination, which must be outside the source (`assert_output_outside_source`).
   - One export at a time. An export and a scan never run together in one server.

## Conventions for every task

- **Branch:** `export`, from `master` once #15–#17 are merged (from `hardening` until then). The shell is Git Bash in `F:\Repos\DataKeepr`.
- **Tests:** `.venv/Scripts/python -m pytest -q -p no:cacheprovider <targets>`, and the whole suite before each commit. Lint with `.venv/Scripts/python -m ruff check .`.
- **Commit messages:** an imperative subject and a body that says why. Nothing about AI and no `Co-Authored-By` trailer (owner rule). Push only when the owner asks.
- **Every test that exports from a source** compares `tests/fs_snapshot.py` snapshots before and after. Tests that need 7-Zip are skipped when it is missing.
- **Shared fixture,** at the top of the new `tests/test_export.py`. It sets the lists directly so the tests do not depend on the rules:

```python
import csv
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from partition_auditor.content import _sevenzip_exe, parse_7z_listing
from partition_auditor.controller import run_scan
from partition_auditor.db import Database
from tests.fs_snapshot import content_snapshot, metadata_snapshot

needs_7z = pytest.mark.skipif(_sevenzip_exe() is None, reason="7-Zip is not installed")
LISTS = {"umowa.txt": ("1", "KEEP"), "zdjecie.jpg": ("1", "REVIEW"), "cache.tmp": ("2", "DELETE"), "faktura.pdf": ("1", "KEEP")}


def _audit(tmp_path: Path) -> tuple[Path, Path]:
    source = tmp_path / "part"
    (source / "Users" / "Jan").mkdir(parents=True)
    for name in LISTS:
        (source / "Users" / "Jan" / name).write_bytes(name.encode())
    output = tmp_path / "audit"
    run_scan(source, output, enable_ai=False)
    with Database(output / "database" / "file_audit.sqlite") as db:
        for rec in db.iter_files():
            if not rec.is_dir:
                rec.list_, rec.verdict = LISTS[rec.name]
                db.upsert_file(rec)
    return source, output


def _names(plan) -> list[str]:
    return sorted(Path(item.rel_path).name for item in plan.files)
```

## File structure

| File | Responsibility |
|---|---|
| `src/partition_auditor/export.py` (new) | `ExportFile`, `ExportPlan`, `plan_export`, `space_problem`, `ExportSettings`, `ExportJob` (folder runner inside) |
| `src/partition_auditor/export_7z.py` (new) | `archive_command`, `knows_keep_access_time`, `run_archive`, `compare_listing`, `verify_archive` |
| `src/partition_auditor/copy_keep.py` | `append_log(out, result)`; `copy_selected` stays for compatibility, built on the same pieces |
| `src/partition_auditor/cli.py` | `export` command |
| `src/partition_auditor/ui.py` | `/api/export/start`, `/api/export/stop`, `/api/export/status`; the export card; `/api/copy` removed |
| `README.md`, `Docs/FINAL_PLAN.md`, Help tab | the export |

---

### Task 1: Which files, and is there room

**Files:** create `src/partition_auditor/export.py`. Test: create `tests/test_export.py`.

- [ ] **Step 1: Write the failing tests:**

```python
from partition_auditor.export import plan_export, space_problem


def test_the_default_selection_is_list_1(tmp_path: Path):
    source, output = _audit(tmp_path)
    assert _names(plan_export(output)) == ["faktura.pdf", "umowa.txt", "zdjecie.jpg"]
    assert _names(plan_export(output, "keep")) == ["faktura.pdf", "umowa.txt"]
    picked = plan_export(output, "paths", paths=[str((source / "Users" / "Jan" / "cache.tmp").resolve()), "D:\\x.txt"])
    assert _names(picked) == ["cache.tmp"]
    assert plan_export(output).total_bytes == len(b"faktura.pdf") + len(b"umowa.txt") + len(b"zdjecie.jpg")


def test_an_export_without_room_is_refused_before_it_starts(tmp_path: Path, monkeypatch):
    _source, output = _audit(tmp_path)
    plan = plan_export(output)
    full = SimpleNamespace(total=100, used=90, free=10)
    monkeypatch.setattr("partition_auditor.export.shutil.disk_usage", lambda path: full)
    problem = space_problem(tmp_path / "new" / "rescue", plan, archive=True)
    assert problem is not None and "free" in problem
    empty = SimpleNamespace(total=2**40, used=0, free=2**40)
    monkeypatch.setattr("partition_auditor.export.shutil.disk_usage", lambda path: empty)
    assert space_problem(tmp_path / "new" / "rescue", plan, archive=True) is None
```

  If the UX plan's Task 2 (owner marks) is already in, also add this test:

```python
def test_owner_marks_move_files_in_and_out(tmp_path: Path):
    source, output = _audit(tmp_path)
    folder = source / "Users" / "Jan"
    with Database(output / "database" / "file_audit.sqlite") as db:
        db.set_owner_decisions([str((folder / "zdjecie.jpg").resolve())], "discard")
        db.set_owner_decisions([str((folder / "cache.tmp").resolve())], "keep")
    assert _names(plan_export(output)) == ["cache.tmp", "faktura.pdf", "umowa.txt"]
```

- [ ] **Step 2: Run them and see them fail** with `ModuleNotFoundError: partition_auditor.export`.

- [ ] **Step 3: Implement:**

```python
@dataclass(frozen=True)
class ExportFile:
    path: str
    rel_path: str
    size: int


@dataclass
class ExportPlan:
    source: str
    files: list[ExportFile]

    @property
    def total_bytes(self) -> int:
        return sum(item.size for item in self.files)


_SELECT = {"list1": "list_ = '1'", "keep": "verdict = 'KEEP'"}
_HEADROOM = 64 * 2**20  # the log, the manifest and 7-Zip's own temporary data


def plan_export(out: Path | str, select: str = "list1", paths: list[str] | None = None) -> ExportPlan:
    """Files to save, in rel_path order. Owner marks apply when the audit has them."""
```

  - Open the audit with `Database` and read `source_root`.
  - Use `owner = "owner_decisions" in {name for (name,) in conn.execute("SELECT name FROM sqlite_master")}`.
  - For `list1` and `keep`:
    - `SELECT path, rel_path, size FROM files [LEFT JOIN owner_decisions USING (path)] WHERE coalesce(is_dir, 0) = 0 AND ...`;
    - the condition is `(({_SELECT[select]}) AND decision IS NOT 'discard' OR decision = 'keep')` with marks, and `{_SELECT[select]}` without them.
  - For `paths`: the same SELECT with `path IN (...)`, in chunks of 500. Paths that are not files of the audit are left out.
  - An unknown `select` raises `ValueError`.

```python
def space_problem(destination: Path, plan: ExportPlan, *, archive: bool) -> str | None:
    """None when the destination's drive has room; otherwise a sentence for the owner.

    An archive needs the whole plan (no compression assumed). A folder needs the files that
    are not already there with the same size.
    """
```

  - Walk up from `destination` to the first folder that exists, and call `shutil.disk_usage` on it.
  - For a folder export, `needed` adds up the sizes of the files whose target `destination_path(destination, rel_path)` does not exist with the same size.
  - Refuse when `free < needed + _HEADROOM`, with the message `"{drive} has {free} free; this export needs about {needed}"`, both sizes in GB with one decimal.

- [ ] **Step 4: Run the tests, then the whole suite.** Expected: PASS.

- [ ] **Step 5: Commit** with the message `Choose the files to export and check the destination has room`.

---

### Task 2: Folder export as a background job

**Behaviour:**
- `ExportJob.start(out, settings)` returns the status at once. A second start while running raises `ExportRequestError(..., status=409)`.
- `stop()` only sets the stop flag and returns the status; it never waits for the thread. The export ends after the file being copied.
- `status()` returns `{"state": "idle"|"running"|"stopping"|"finished"|"stopped"|"failed", "format", "destination", "archive", "files_done", "files_total", "bytes_done", "bytes_total", "current", "copied", "skipped", "failed", "changed", "failures": [first 50], "error"}`.
- Each result is appended to `copy_log.csv` as soon as the file is done, so a stopped export keeps its log.
- At the end, finished or stopped, `<destination>/_partition_auditor_export.csv` lists every planned file with `rel_path, size, mtime, verdict, category, owner_decision, sha256, status`.

**Files:**
- Modify: `src/partition_auditor/export.py` (`ExportSettings`, `ExportRequestError`, `ExportJob`, `_run_folder`)
- Modify: `src/partition_auditor/copy_keep.py` (`append_log`; `copy_selected` uses it)
- Test: `tests/test_export.py`

- [ ] **Step 1: Write the failing tests:**

```python
from partition_auditor import copy_keep
from partition_auditor.export import ExportJob, ExportSettings


def test_a_folder_export_runs_in_the_background_and_leaves_the_source_alone(tmp_path: Path):
    source, output = _audit(tmp_path)
    before = (metadata_snapshot(source), content_snapshot(source))
    job = ExportJob()
    job.start(output, ExportSettings(format="folder", destination=str(tmp_path / "rescue")))
    status = job.wait(timeout=30)
    assert (status["state"], status["copied"], status["failed"]) == ("finished", 3, 0)
    assert (tmp_path / "rescue" / "Users" / "Jan" / "umowa.txt").read_bytes() == b"umowa.txt"
    with (tmp_path / "rescue" / "_partition_auditor_export.csv").open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert sorted(row["rel_path"] for row in rows) == [
        "Users/Jan/faktura.pdf",
        "Users/Jan/umowa.txt",
        "Users/Jan/zdjecie.jpg",
    ]
    assert {row["status"] for row in rows} == {"copied"}
    assert (metadata_snapshot(source), content_snapshot(source)) == before


def test_a_stopped_folder_export_keeps_its_log_and_a_rerun_skips_what_is_done(tmp_path: Path, monkeypatch):
    _source, output = _audit(tmp_path)
    job = ExportJob()
    real = copy_keep._copy_one

    def first_then_stop(database, destination, path):
        result = real(database, destination, path)
        job.stop()
        return result

    monkeypatch.setattr("partition_auditor.export._copy_one", first_then_stop)
    settings = ExportSettings(format="folder", destination=str(tmp_path / "rescue"))
    job.start(output, settings)
    status = job.wait(timeout=30)
    assert (status["state"], status["copied"]) == ("stopped", 1)
    with (output / "copy_log.csv").open(encoding="utf-8") as handle:
        assert len(list(csv.DictReader(handle))) == 1
    monkeypatch.setattr("partition_auditor.export._copy_one", real)
    job.start(output, settings)
    status = job.wait(timeout=30)
    assert (status["state"], status["skipped"], status["copied"]) == ("finished", 1, 2)


def test_an_export_into_the_source_is_refused(tmp_path: Path):
    source, output = _audit(tmp_path)
    with pytest.raises(ValueError):
        ExportJob().start(output, ExportSettings(format="folder", destination=str(source / "rescue")))
    assert not (source / "rescue").exists()
```

- [ ] **Step 2: Run them and see them fail** (ImportError for `ExportJob`).

- [ ] **Step 3: Implement.**
  - `ExportSettings(select="list1", paths=None, format="folder", destination="", level="fast", volume_size=None)`. `format` is `folder` or `7z`.
  - `start` runs these checks in the caller's thread, so the page and the CLI get the error at once:
    1. `plan_export`;
    2. `assert_output_outside_source(plan.source, destination)`, whose `OutputInsideSource` is a `ValueError`;
    3. `space_problem`, which raises `ExportRequestError` with status 400;
    4. 7-Zip presence for `7z`.
    
    Only then is a daemon thread started.
  - `_run_folder`:
    - for each file: check the stop flag, call `_copy_one` (imported into `export.py`, so tests can replace it), call `copy_keep.append_log(out, result)`, and update the counters;
    - write the destination manifest at the end, in a `finally`.
  - `wait(timeout)` joins the thread and returns `status()`. It is for the CLI and the tests.
  - `copy_keep.append_log(out, result)` appends one row with the current `copy_log.csv` columns, writing the header when the file is new. `copy_selected` keeps its signature and now uses `append_log` per file.

- [ ] **Step 4: Run the new tests and `tests/test_copy_ui.py`, then the whole suite.** Expected: PASS.

- [ ] **Step 5: Commit** with the message `Export kept files to a folder in the background`.

---

### Task 3: Export into a 7-Zip archive

**Files:**
- Create: `src/partition_auditor/export_7z.py`
- Modify: `src/partition_auditor/export.py` (`_run_archive` for `format="7z"`)
- Test: `tests/test_export.py`

- [ ] **Step 1: Write the failing tests:**

```python
from partition_auditor.export_7z import archive_command, compare_listing


def test_the_archive_command_only_creates_a_new_archive(tmp_path: Path):
    command = archive_command("7z.exe", tmp_path / "a.7z", tmp_path / "list.txt", tmp_path, level="fast", volume_size="4g")
    assert command[:3] == ["7z.exe", "a", "-t7z"]
    assert not {"-sdel", "u", "d", "rn"} & set(command)
    for switch in ("-mx=1", "-ms=off", "-scsUTF-8", f"-w{tmp_path}", "-v4g"):
        assert switch in command
    assert command[-2:] == [str(tmp_path / "a.7z"), f"@{tmp_path / 'list.txt'}"]
    with pytest.raises(ValueError):
        archive_command("7z.exe", tmp_path / "a.7z", tmp_path / "list.txt", tmp_path, volume_size="4g -sdel")


def test_the_listing_check_names_missing_and_changed_files():
    failures = compare_listing({"a.txt": 1, "b.txt": 2, "c.txt": 3}, {"a.txt": 1, "c.txt": 4})
    assert failures == [
        {"rel_path": "b.txt", "status": "failed", "error": "not in the archive: 7-Zip could not read it"},
        {"rel_path": "c.txt", "status": "changed", "error": "4 bytes in the archive, 3 in the audit: changed since the scan"},
    ]


@needs_7z
def test_a_7z_export_is_verified_and_leaves_the_source_alone(tmp_path: Path):
    source, output = _audit(tmp_path)
    before = (metadata_snapshot(source), content_snapshot(source))
    job = ExportJob()
    job.start(output, ExportSettings(format="7z", destination=str(tmp_path / "rescue")))
    status = job.wait(timeout=120)
    assert (status["state"], status["failed"]) == ("finished", 0)
    archive = Path(status["archive"])
    assert archive.parent == tmp_path / "rescue" and archive.suffix == ".7z"
    listed = subprocess.run(
        [_sevenzip_exe(), "l", "-slt", "-ba", "-sccUTF-8", str(archive)], capture_output=True, check=True
    ).stdout.decode("utf-8")
    paths = {path for path, _size, _crc in parse_7z_listing(listed)}
    assert paths == {"Users/Jan/faktura.pdf", "Users/Jan/umowa.txt", "Users/Jan/zdjecie.jpg", "_partition_auditor_export.csv"}
    assert (tmp_path / "rescue" / (archive.stem + ".csv")).is_file()
    assert (metadata_snapshot(source), content_snapshot(source)) == before


@needs_7z
def test_a_7z_export_takes_paths_longer_than_260_characters(tmp_path: Path):
    from partition_auditor.scanner import extended_path

    source = tmp_path / "part"
    deep = source / "Zdjęcia" / ("ą" * 60) / ("ł" * 60) / ("ę" * 60) / ("ś" * 60)
    os.makedirs(extended_path(str(deep)))
    with open(extended_path(str(deep / "umowa ąę.txt")), "wb") as handle:
        handle.write("umowa".encode())
    output = tmp_path / "audit"
    run_scan(source, output, enable_ai=False)
    with Database(output / "database" / "file_audit.sqlite") as db:
        for rec in db.iter_files():
            if not rec.is_dir:
                rec.list_ = "1"
                db.upsert_file(rec)
    job = ExportJob()
    job.start(output, ExportSettings(format="7z", destination=str(tmp_path / "rescue")))
    status = job.wait(timeout=120)
    assert (status["state"], status["failed"]) == ("finished", 0)


def test_a_stopped_7z_export_removes_its_partial_archive(tmp_path: Path, monkeypatch):
    _source, output = _audit(tmp_path)
    job = ExportJob()

    def stalled(command, cwd, on_progress, stop):
        Path(command[-2]).write_bytes(b"7z partial")
        stop.wait(10)
        return 255, "stopped"

    monkeypatch.setattr("partition_auditor.export.run_archive", stalled)
    monkeypatch.setattr("partition_auditor.export._sevenzip_exe", lambda: "7z.exe")
    monkeypatch.setattr("partition_auditor.export.knows_keep_access_time", lambda exe, work: False)
    job.start(output, ExportSettings(format="7z", destination=str(tmp_path / "rescue")))
    job.stop()
    status = job.wait(timeout=30)
    assert status["state"] == "stopped"
    assert list((tmp_path / "rescue").glob("partition-audit-*.7z*")) == []
```

  `tests/test_export.py` also needs `import os`.

- [ ] **Step 2: Run them and see them fail** (ModuleNotFoundError for `export_7z`).

- [ ] **Step 3: Implement `export_7z.py`:**

```python
LEVELS = {"store": "-mx=0", "fast": "-mx=1", "normal": "-mx=5"}
MANIFEST_NAME = "_partition_auditor_export.csv"
_VOLUME = re.compile(r"\d{1,6}[kmg]", re.IGNORECASE)


def archive_command(exe: str, archive: Path, list_file: Path, work_dir: Path, *, level: str = "fast",
                    volume_size: str | None = None, keep_access_time: bool = False) -> list[str]:
    """`7z a` for a new archive. Never -sdel, u, d or rn: the source is only read."""
    if level not in LEVELS:
        raise ValueError(f"compression must be one of {', '.join(LEVELS)}")
    command = [exe, "a", "-t7z", LEVELS[level], "-ms=off", "-mmt=on", "-scsUTF-8", "-bso0", "-bsp1", f"-w{work_dir}"]
    if keep_access_time:
        command.append("-ssp")
    if volume_size:
        if not _VOLUME.fullmatch(volume_size):
            raise ValueError("volume size is a number with k, m or g, for example 4g")
        command.append(f"-v{volume_size}")
    return command + [str(archive), f"@{list_file}"]


def compare_listing(expected: dict[str, int], found: dict[str, int]) -> list[dict]:
    """Failures for files missing from the archive; 'changed' for a size that differs from the audit."""
    problems = []
    for rel, size in expected.items():
        if rel not in found:
            problems.append({"rel_path": rel, "status": "failed", "error": "not in the archive: 7-Zip could not read it"})
        elif found[rel] != size:
            problems.append({
                "rel_path": rel,
                "status": "changed",
                "error": f"{found[rel]} bytes in the archive, {size} in the audit: changed since the scan",
            })
    return problems
```

  `export_7z.py` also has:
  - **`knows_keep_access_time(exe, work_dir) -> bool`** runs `7z a -ssp` on a one-byte probe file in `work_dir` and deletes both files afterwards. Exit code 7 means the switch is unknown.
  - **`run_archive(command, cwd, on_progress, stop) -> tuple[int, str]`** runs `subprocess.Popen` with:
    - `cwd` set to the source root;
    - `stdin=DEVNULL`, `stdout=PIPE`, `stderr=PIPE`;
    - `creationflags=CREATE_NO_WINDOW`.
    
    It works like this:
    - a helper thread reads stderr;
    - stdout is read in chunks, and the last `(\d{1,3})%` match goes to `on_progress`;
    - when `stop` is set, it calls `terminate()` and `wait()`;
    - it returns the exit code and the last 2,000 characters of stderr.
  - **`verify_archive(exe, archive, expected) -> tuple[list[dict], str | None]`**:
    1. `7z t -bso0 -bsp0 <archive>`; a non-zero exit is a fatal error that carries the stderr tail;
    2. `7z l -slt -ba -sccUTF-8 <archive>` through `parse_7z_listing`, which already turns `\` into `/`;
    3. `compare_listing(expected, found)`, with the manifest name left out of `found`.

  `export._run_archive` does this:
  1. It creates the work folder `<destination>/.<stem>.tmp/`.
  2. It writes the manifest there as `MANIFEST_NAME`. A file of that name at the source root is refused at start.
  3. It writes `list.txt` (UTF-8): one `rel_path` per line, then the manifest's absolute path.
  4. It refuses to start if `<stem>.7z` or `<stem>.7z.001` exists.
  5. It runs `run_archive` with `cwd=plan.source`.
  6. Exit codes:
     - 0 and 1 (1 = some files could not be read) go on to `verify_archive`; the archive path is `<stem>.7z.001` when volumes were asked for;
     - 255 after a stop deletes `<stem>.7z*`;
     - anything else ends in `failed` with the stderr tail.
  7. It writes `<destination>/<stem>.csv`: the manifest rows plus `status`, where `archived` is the default and failures and changes come from verification.
  8. It removes the work folder in a `finally`.

- [ ] **Step 4: Run the tests (the 7-Zip ones run on this machine), then the whole suite.** Expected: PASS.

- [ ] **Step 5: Commit** with the message `Export kept files into a verified 7-Zip archive`.

---

### Task 4: `partition-auditor export`

**Files:** modify `src/partition_auditor/cli.py`. Test: `tests/test_export.py`.

- [ ] **Step 1: Write the failing test:**

```python
from partition_auditor.cli import main


def test_export_from_the_command_line(tmp_path: Path, capsys):
    source, output = _audit(tmp_path)
    assert main(["export", "--out", str(output), "--to", str(tmp_path / "rescue")]) == 0
    assert "copied 3, skipped 0, failed 0" in capsys.readouterr().out
    assert main(["export", "--out", str(output), "--to", str(source / "inside")]) == 2
    assert "inside" in capsys.readouterr().err
```

- [ ] **Step 2: Run it and see it fail** (argparse: invalid choice 'export').

- [ ] **Step 3: Implement** `partition-auditor export --out AUDIT --to DEST [--format folder|7z] [--select list1|keep] [--compression fast|normal|store] [--volume-size 4g]`:
  - It runs an `ExportJob`.
  - It prints a line at most every 2 seconds: `export: 120/4,500 files, 1.2/48.0 GB`.
  - It ends with `copied N, skipped N, failed N` (folder) or `archived N, changed N, failed N: <archive>` (7z).
  - Exit codes: 0 when nothing failed, 1 when some files failed, 2 when the export was refused (destination inside the source, no room, no 7-Zip, bad option); the reason goes to stderr.
  - Ctrl+C stops the job and returns 130.

- [ ] **Step 4: Run the test, then the whole suite.** Expected: PASS.

- [ ] **Step 5: Commit** with the message `Add the export command`.

---

### Task 5: The export card on the page

**Files:** modify `src/partition_auditor/ui.py`:
- new endpoints `POST /api/export/start`, `POST /api/export/stop`, `GET /api/export/status`;
- `/api/copy` and its NDJSON code removed;
- the export card in the Review tab.

Test: `tests/test_scan_ui.py`; adjust the copy tests in `tests/test_copy_ui.py` that used `/api/copy`.

- [ ] **Step 1: Write the failing test** in `tests/test_scan_ui.py`; import `_audit` from `tests.test_export`:

```python
def test_the_page_runs_an_export_in_the_background(tmp_path: Path):
    _source, output = _audit(tmp_path)
    with _served(make_server(output, 0)) as server:
        code, status = _request(
            server, "POST", "/api/export/start", {"select": "list1", "format": "folder", "destination": str(tmp_path / "rescue")}
        )
        assert code == 200
        for _ in range(100):
            code, status = _request(server, "GET", "/api/export/status")
            if status["state"] in {"finished", "failed", "stopped"}:
                break
            time.sleep(0.1)
        assert (status["state"], status["copied"]) == ("finished", 3)
        code, _ = _request(server, "POST", "/api/export/start", {"format": "zip", "destination": str(tmp_path / "r2")})
        assert code == 400
        code, _ = _request(
            server,
            "POST",
            "/api/export/start",
            {"format": "folder", "destination": str(tmp_path / "r3")},
            headers={"Origin": "http://evil.example"},
        )
        assert code == 403
        code, _ = _request(server, "POST", "/api/copy", {"destination": str(tmp_path / "r4"), "paths": []})
        assert code == 404
```

- [ ] **Step 2: Run it and see it fail** (404 for `/api/export/start`).

- [ ] **Step 3: Implement.**
  - **The server** keeps one `ExportJob`:
    - `start` maps `ValueError` and `ExportRequestError` to 400 or 409 `text/plain`;
    - `start` answers 409 while a scan runs, and `/api/scan/start` answers 409 while an export runs.
  - **The card replaces "Copy selected" and "Copy progress":**

    ```
    What   (•) List 1 without "not needed"   ( ) KEEP only   ( ) Selected files (N · X GB)
    To     (•) Folder   ( ) 7z archive        Destination [E:/rescue] [Browse]
    7z     Compression [fast ▾]   Split into [    ] (e.g. 4g)
    [Start export] [Stop]      ▓▓▓▓░░░░ 120/4,500 files · 1.2/48.0 GB · ETA 25 min
    Result copied 118 · skipped 0 · failed 2 (list) · E:/rescue/partition-audit-20261220-1130.7z
    ```

    The element ids are `export-select`, `export-format`, `dest`, `export-level`, `export-volume`, `export-start`, `export-stop`, `export-bar` and `export-result`.
  - **"Selected files"** posts the paths the copy button gathered before, so the current filter still works by selecting all filtered.
  - **Polling:** the page polls `/api/export/status` every second while the export runs, and once when the page opens, so an export started before a reload shows up.

- [ ] **Step 4: Run the tests, then the whole suite.** Manual check on a copy of F:\D_OUT_facts:
  - export List 1 to a folder on another drive;
  - close the tab halfway and reopen it: the export is still running;
  - repeat as a 7z archive and open it in 7-Zip File Manager.

- [ ] **Step 5: Commit** with the message `Run exports from the page in the background`.

---

### Task 6: Documentation

- [ ] **Step 1:** README: the export (both formats, the default selection, the manifest, verification, free space, resume and restart), the `export` command, and exit codes.
- [ ] **Step 2:** FINAL_PLAN:
  - §18 step 1 ("Rescue first") is built in, as `partition-auditor export` and the page;
  - §2: 7-Zip may create an archive at the destination; it never writes to the source; the scan still only lists archives.
- [ ] **Step 3:** The Help tab matches the README. The module docstring of `content.run_7z_list` stays: the scan never unpacks.
- [ ] **Step 4:** Commit with the message `Describe the export`.

---

### Task 7 (optional, owner decision): Password for the archive

- **Create:** `7z a -p -mhe=on` with the password written to 7-Zip's stdin, so it is not on the command line. This was checked with 7-Zip 19.00.
- **Verify:** 7-Zip 19.00 does not read the password from stdin for `7z t` (checked). The test step therefore passes `-p<password>`. While `7z t` runs, another program of the same user can read that command line.
- **Never stored:** the password is not logged and not kept in `status()` or in the page's saved form values.
- **Entry:** CLI `--password` with a prompt (`getpass`), or the environment variable `PARTITION_AUDITOR_ARCHIVE_PASSWORD`; never a command-line value. On the page, a password field that is cleared after start.
- **Test:** 7-Zip only; the archive opens with the password and not without it.
- **Recommendation:** ship Tasks 1–6 first, and add this only if the archive will leave this computer (a cloud drive, a stick).

## Owner decisions needed

1. **Default selection:** List 1 without "not needed", plus "keep" marks (recommended), or KEEP only?
2. **Archive:** non-solid and "fast" (recommended), or solid / "normal" for a smaller archive?
3. **Password:** later (recommended), or now with the command-line trade-off at test time?
4. **`/api/copy`:** remove it (recommended; the page is its only client), or keep it beside the export?
5. **7-Zip version:** 19.00 (2019) works for everything above. A current version adds `-ssp`, which leaves the source files' access times alone while archiving.

## Self-review

- **Coverage:** folder export → Task 2; 7z archive → Task 3; the selection of kept files → Task 1; runs in the background and survives the page → Tasks 2 and 5; free space → Task 1; verification → Tasks 2 and 3; CLI → Task 4; docs → Task 6.
- **Safety:** the command builder is tested to never contain a deleting or updating command. Every export test compares source snapshots, except the long-path test, where the snapshot helper's own path handling would be the thing under test.
- **Names:**
  - `ExportFile`, `ExportPlan`, `plan_export`, `space_problem`, `ExportSettings`, `ExportJob` (`start`, `stop`, `status`, `wait`), `ExportRequestError`, `archive_command`, `knows_keep_access_time`, `run_archive`, `compare_listing`, `verify_archive`, `MANIFEST_NAME` and `append_log` are used the same way in every task;
  - `run_archive`, `_sevenzip_exe`, `knows_keep_access_time` and `_copy_one` are imported into `export.py` by name, so the tests can replace them there.
