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
partition-auditor scan D:\ --out E:\audit [--sha256 all|lists] [--no-resume]
```

The scan writes `database/file_audit.sqlite`, `files.csv`, `inventory.md`, `registry_map.md`, `extraction.md` and `logs/scan.log` under `--out`. It refuses to start when `--out` is inside the source. Offline registry hives and browser history are read in place (`immutable=1` for SQLite). Documents, spreadsheets, presentations, photos and archives are read in place too; archives are listed, not unpacked.

OCR and video metadata are optional. Install [Tesseract](https://github.com/UB-Mannheim/tesseract/wiki) on Windows with the Polish and English language data, put `tesseract.exe` on `PATH`, then `uv pip install -e ".[ocr]"`. Install FFmpeg the same way if you want `ffprobe` duration and codec info. When either program is missing, the scan still finishes and `extraction.md` says so. Model selection and `list-models` belong to a later stage.

## Tests

```text
.venv\Scripts\python -m pytest
```
