# Partition Auditor

Read-only, AI-assisted safety audit of an old Windows 10 partition before it is deleted.

The tool scans a partition, harvests NTFS metadata (owner SID, `Zone.Identifier`, file ID,
magic bytes, quick hash), builds an application map from the old installation's registry hives,
triages files with deterministic rules, sends only the ambiguous remainder to a local LLM
(OpenAI-compatible endpoint), and produces three reports:

1. **List 1 — KEEP / REVIEW** — files that may contain personal data worth rescuing.
2. **List 2 — DELETE_CANDIDATE (> 90 %)** — files with no personal or unique data, every safety
   rule satisfied.
3. **Register 3 — UNSCANNED / ERRORS** — files that could not be read or classified.

**The program never deletes, moves, renames or modifies anything on the scanned partition.**
All output goes to a different disk chosen by the user.

Design: [`FINAL_PLAN.md`](FINAL_PLAN.md).

## Requirements

- Windows 11, Python 3.12+ (a `.venv` created with `uv venv --python 3.12 .venv` works)
- `uv pip install -e ".[dev]"`
- A local OpenAI-compatible endpoint (default `http://127.0.0.1:8888/v1`). The API key is
  resolved from `--api-key`, then `PARTITION_AUDITOR_API_KEY`, then the Unsloth Studio key cache.

## Usage

```text
partition-auditor scan D:\ --out E:\audit [--sha256 all|lists] [--no-resume] [--no-ai] [--fast] [--base-url http://127.0.0.1:8888/v1] [--model qwen3-4b] [--model-pass2 qwen3-8b] [--batch-size 10] [--timeout 60] [--api-key KEY]
partition-auditor list-models [--base-url http://127.0.0.1:8888/v1]
partition-auditor help
partition-auditor help scan
partition-auditor benchmark --out E:\bench
partition-auditor benchmark --source D:\Tree --out E:\bench
```

The endpoint is OpenAI-compatible. Pass 1 uses `--model` (default `qwen3-4b`). Files that are still uncertain go to `--model-pass2` (default `qwen3-8b`). The API key is `--api-key`, then `PARTITION_AUDITOR_API_KEY`, then `~/.unsloth/api_key` (or the Unsloth cache / Windows Local AppData copy). A local server that does not check keys can be used with an empty key.

The scan writes `database/file_audit.sqlite`, `files.csv`, `inventory.md`, `registry_map.md`, `extraction.md`, `classification.md` and `logs/scan.log` under `--out`. It refuses to start when `--out` is inside the source. Offline registry hives and browser history are read in place (`immutable=1` for SQLite). Documents, spreadsheets, presentations, photos and zip/tar/gzip archives are read in place too; archives are listed, not unpacked. `.doc`, `.xls`, `.ppt`, `.pst`, `.7z` and `.rar` are not opened; they are marked REVIEW with reason `unsupported format - manual review` and are never deletion candidates. With AI enabled (no `--no-ai`) the scan probes the endpoint first: three tries, then an error and nothing is written. If the model stops answering during classification, three attempts per batch fail the scan with an error; the database is marked interrupted and the same command resumes. `--no-ai` scans without AI and never probes the endpoint. A model `DELETE` is only a proposal until the decision engine runs. The engine then writes `keep_review.md` (List 1), `delete_candidates_over_90.md` (List 2, only when every safety rule holds and confidence is at least 90%), `unscanned_and_errors.md` (Register 3), `near_threshold_70_90.md`, `duplicate_groups.md`, `driver_packages.md`, `report.md`, `report.html` and `summary.json`. Folders recognised as redistributable driver packages (an `.inf` next to `.cat`/`.sys`/`.dll`, or an installer wrapper above one) are proposed for deletion as a whole — personal-type files inside keep their own review path. When a scan from an older version left files marked unreachable, or the model returned invalid responses, `summary.json` counts them under `ai` and the report headline warns that those files stay REVIEW. An `.exe` is never sent to the model: the scan checks its Authenticode signature in place (offline, cache-only, the file is not run). A valid signature makes it a List 2 candidate (published program, obtainable again); a missing or broken signature keeps it on List 1 as REVIEW. Anything in a protected area stays REVIEW whatever the signature says. `.dll`, `.sys`, `.efi` and other PE types are not signature-checked. `.doc`, `.xls`, `.ppt`, `.pst`, `.7z` and `.rar` stay on List 1 as REVIEW.

OCR and video metadata are optional. Install [Tesseract](https://github.com/UB-Mannheim/tesseract/wiki) on Windows with the Polish and English language data, put `tesseract.exe` on `PATH`, then `uv pip install -e ".[ocr]"`. Install FFmpeg the same way if you want `ffprobe` duration and codec info. When either program is missing, the scan still finishes and `extraction.md` says so.

## Copying files worth keeping

Open a page that listens only on this computer. It can start a scan, and it can copy the files you select. It has no way to delete, move, or rename anything on the scanned disk.

```text
partition-auditor ui --out E:\audit
partition-auditor ui --out E:\audit --port 8765
```

The browser opens at `http://127.0.0.1:8765/`. The scan form uses the same options as `partition-auditor scan`: source, output directory, `--sha256 all|lists`, resume, `--no-ai`, base URL, both model ids, API key, batch size, and timeout. Start runs that scan. Pause holds it after the current file is saved under the output directory, and Continue goes on from there. Stop ends it the way Ctrl+C does: the output database is marked interrupted and a later scan can resume. The page shows whether the scan is idle, running, paused, stopped, finished, or failed, how many files have been processed, the current phase, and errors. A preview pass counts the source files first (`counting` phase), so the console and the page draw a progress bar against a real total: the walk shows files seen so far, the content phase shows files read, and each model pass shows batches finished; when a phase has no total the bar slides instead. The scanned disk is only read.

List 1 (KEEP/REVIEW) is shown first. Filter by verdict, category, pool, path, extension, and size, or switch to the near-threshold set and the other lists. Select files, a whole folder, or everything currently filtered. Choose a destination that is not inside the scanned partition. Copies keep the relative path and timestamps, and each file is checked with SHA-256. Run the copy again to skip files that are already identical. Progress is shown on the page. The log is `E:\audit\copy_log.csv` and `E:\audit\copy_manifest.json`. Files that could not be copied are listed there with the error.
## Running on Windows 11

Do a dry run on a small folder before the old Windows partition. The program only reads that folder. All reports go to a different disk.

```text
uv venv --python 3.12 .venv
.venv\Scripts\activate
uv pip install -e ".[dev]"
partition-auditor scan C:\Temp\audit-sample --out E:\audit-sample --no-ai
```

Open `E:\audit-sample\report.html`. Check that List 1 contains the personal files you expect and that List 2 does not. When that looks right, scan the real partition. Point `--out` at a disk that is not the one being scanned, and leave enough free space for the database and reports.

```text
partition-auditor scan D:\ --out E:\audit --base-url http://127.0.0.1:8888/v1 --model qwen3-4b --model-pass2 qwen3-8b
```

Ctrl+C or closing the window stops the run and marks it interrupted. Start the same command again to resume: files already stored are not read a second time, and the finished database matches a run that was not stopped. `kill -9` cannot flush the last file, but the next resume still continues from the last committed record. If `E:\audit\database\file_audit.sqlite` is corrupt or locked, or the output disk is full, the scan stops with an error and does not change `D:\`.

A larger synthetic benchmark is opt-in and is not part of the normal test run:

```text
set PARTITION_AUDITOR_SCALE_FILES=100000
.venv\Scripts\python -m pytest tests/test_scale.py -q
```

## Tests

OCR and video metadata are optional. Install [Tesseract](https://github.com/UB-Mannheim/tesseract/wiki) on Windows with the Polish and English language data, put `tesseract.exe` on `PATH`, then `uv pip install -e ".[ocr]"`. Install FFmpeg the same way if you want `ffprobe` duration and codec info. When either program is missing, the scan still finishes and `extraction.md` says so. Model selection and `list-models` belong to a later stage.

## Tests

```text
.venv\Scripts\python -m pytest
```
