# DataKeepr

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

Design: [`FINAL_PLAN.md`](Docs/FINAL_PLAN.md).

## Requirements

- Windows 11, Python 3.12+ (a `.venv` created with `uv venv --python 3.12 .venv` works)
- `uv pip install -e ".[dev]"`
- A local OpenAI-compatible endpoint (default `http://127.0.0.1:8888/v1`). The API key is
  resolved from `--api-key`, then `PARTITION_AUDITOR_API_KEY`, then the Unsloth Studio key cache.

## Usage

```text
DataKeepr scan D:\ --out E:\audit [--sha256 all|lists] [--no-resume] [--no-ai] [--fast] [--base-url http://127.0.0.1:8888/v1] [--model qwen3-4b] [--model-pass2 qwen3-8b] [--batch-size 10] [--timeout 60] [--temperature 0] [--temperature-pass2 0] [--parallel-requests 1] [--io-workers 4] [--folder-provider chat|jev] [--jev-model jev-latest] [--api-key KEY]
DataKeepr list-models [--base-url http://127.0.0.1:8888/v1]
DataKeepr report --out E:\audit
DataKeepr export --out E:\audit --to F:\rescue --select list1|keep [--format folder|7z] [--compression fast|normal|store] [--volume-size 4g]
DataKeepr help
DataKeepr help scan
DataKeepr benchmark --out E:\bench
DataKeepr benchmark --source D:\Tree --out E:\bench
```

The endpoint is OpenAI-compatible. Pass 1 uses `--model` (default `qwen3-4b`). Files that are still uncertain go to `--model-pass2` (default `qwen3-8b`). The API key is `--api-key`, then `PARTITION_AUDITOR_API_KEY`, then `~/.unsloth/api_key` (or the Unsloth cache / Windows Local AppData copy). A local server that does not check keys can be used with an empty key. `--temperature` sets the sampling temperature of every request (default 0); `--temperature-pass2` sets it for the pass-2 model, which also runs the folder pass, when that model differs from the pass-1 model (default: `--temperature`). Some hosted models accept only their default temperature 1; for repeatable decisions give pass 2 a model that accepts 0 and `--temperature-pass2 0`.

`--parallel-requests N` (1-8, default 1) keeps N model requests in flight during the folder pass and both file passes. Answers are still applied in batch order, and only the scan's own thread writes the database. A remote gateway can usually take 4; a local model server on one GPU gains nothing, so the default sends one request after another. When a request still fails after its retries, or the scan is stopped, batches not yet sent are cancelled and requests already sent end on their own `--timeout`; Ctrl+C waits for them before the program exits. A busy server that answers HTTP 429 or 503 with `Retry-After: <seconds>` gets that wait, at most 60 s, before the next attempt. `--io-workers N` (1-32, default 4) reads the header and hash of N files at once during the walk (the full and `--no-ai` scans; `--fast` reads no content, so it barely matters there). It hides per-file disk latency, not bandwidth, and the walk's metadata (NTFS owner, streams, timestamps) stays one file at a time.

The scan writes `database/file_audit.sqlite`, `files.csv`, `inventory.md`, `registry_map.md`, `extraction.md`, `classification.md` and `logs/scan.log` under `--out`. It refuses to start when `--out` is inside the source. Offline registry hives and browser history are read in place (`immutable=1` for SQLite). Documents, spreadsheets, presentations, photos and zip/tar/gzip archives are read in place too; archives are listed, not unpacked. PDF text comes from the first five pages without rebuilding the page layout, so paragraphs may appear in another order than on the page; the sample is only used to classify the file. `.doc`, `.xls`, `.ppt`, `.pst`, `.7z` and `.rar` are not opened; they are marked REVIEW with reason `unsupported format - manual review` and are never deletion candidates. When 7-Zip is installed, a `.7z` is listed by `7z l` (never unpacked) so a copy unpacked next to it can be found; the archive itself still stays REVIEW. With AI enabled (no `--no-ai`) the scan probes the endpoint first: three tries, then an error and nothing is written. It then sends each model one short request with the scan's settings (its temperature, JSON); a model that refuses it, for example an unknown id or a model that only accepts its default temperature, stops the scan with the server's message before the disk is read. Files that the rules decide on their own (system files, caches, temp files, the recycle bin) are never sent to the model. Before the file passes, a folder pass asks the pass-2 model once per folder what the folder is as a whole (`user_content`, `reproducible`, `mixed` or `unknown`, a short description, and the names of unique items), from file and subfolder names, sizes and dates only. With `--folder-provider jev` this pass runs on the TypeSafe Jev model instead: one Choice question per folder with those same four labels goes to the Jev API rather than the local endpoint; `--jev-model` names the model (default `jev-latest`, also `models.jev` in the rules file) and the scan probes it once at its start like the endpoint. Jev answers the label only: a folder then has no short description and no file is named unique, so the `folder holds user content` brake still applies while `folder pass named this file unique` never fires; the file passes keep their models. Each file's prompt carries its folder's role and the roles of up to two folders above it. Outside protected areas the role never moves a file to List 2: a model `DELETE` in a `user_content` folder, or of a file the folder pass named unique, stays REVIEW with the reason `folder holds user content (...)`. Inside a protected area (Desktop, Documents, Downloads, AppData, the rest of `Users` and the other folders in `rules/protected_paths.yaml`) a file reaches List 2 only with a second proof that it can be obtained again: a valid Authenticode signature, a model `DELETE` of at least 0.95 (`protected_area_delete_confidence` in `rules/decision_rules.yaml`) with no uncertainties in a folder the folder pass judged `reproducible`, or a fact read from the file itself (below). Apart from the facts, a file the folder pass named unique, a `user_content` folder and the Visual Studio caches `.vs` and `ipch` never qualify, and every other safety rule still applies. Facts are decided by rule, without the model: an empty file (0 bytes, not a personal type, outside projects and system trees); a `.cer`/`.crt`/`.der` certificate without a private key (one that holds a private key is KEEP); a `.lnk` that only starts a program, with no arguments (other shortcuts and `.url` files go to the model with their target or URL in the sample); a `.nupkg` signed by the nuget.org repository and a Jenkins `.hpi` whose manifest URL is the Jenkins project's (a `.nupkg` without that signature stays REVIEW: it may be a local build); an identical copy of a file that stays on List 1 (below); and a copy of an archive member whose CRC32 agrees (below). Files that share size and quick hash get a full SHA-256 in the content pass; of identical copies one stays on List 1 (a KEEP file first, then one not named like a copy, such as `x (1).pdf` or `x - Copy.pdf`, and not on the Desktop or in Downloads) and the others go to List 2 whatever their type; the kept copy's reasons say so. Copies inside a project, a repository (a folder with `.git`, a solution or a manifest such as `package.json`) or a system tree stay where they are. Folder answers are cached, so a resumed scan does not ask about an unchanged folder again; `classification.md` says how many folders got a role. A file's answer is cached under everything the model was shown about it (path, sample, summary, folder roles and the pass), so a later scan into the same output folder reuses it only when that input is unchanged: a copy in another folder, or a file a newer version reads better, is asked again. If the model stops answering during classification, three attempts per batch fail the scan with an error; the database is marked interrupted and the same command resumes. A request the server refuses (HTTP 400/413/422, for example a batch longer than the model context) is split into smaller batches, and a file that is still refused is marked REVIEW while the scan goes on. A request that gets no answer within `--timeout` is split the same way; a single file that still times out stops the scan (a slow model needs a longer `--timeout`). `--no-ai` scans without AI and never probes the endpoint; a file whose first-pass answer was still waiting for the second pass stays REVIEW. A model `DELETE` is only a proposal until the decision engine runs. The engine then writes `keep_review.md` (List 1), `delete_candidates_over_90.md` (List 2, only when every safety rule holds and confidence is at least 90%), `unscanned_and_errors.md` (Register 3), `near_threshold_70_90.md`, `duplicate_groups.md`, `driver_packages.md`, `report.md`, `report.html` and `summary.json`. Folders recognised as redistributable driver packages (a device-driver `.inf` — a `[Version]` section with `Class`/`ClassGuid`, never `autorun.inf` — next to `.cat`/`.sys`/`.dll`, or an installer wrapper above one) are proposed for deletion as a whole — personal-type files and files the model wants to keep stay on their own review path. When a scan from an older version left files marked unreachable, or the model returned invalid responses, `summary.json` counts them under `ai` and the report headline warns that those files stay REVIEW. With the model on, `summary.json` also has `model_requests`: every request the scan sent (retries and split batches included) by phase (`check`, `folders`, `classify`) and by model, failures by type, and the total and slowest request time. `logs/scan.log` gets the same totals when the scan finishes. An `.exe` is never sent to the model: the scan checks its Authenticode signature in place (offline, cache-only, the file is not run). `.msi` and `.msix`/`.appx` installer packages get the same check and the same outcome. A valid signature makes it a List 2 candidate (published program, obtainable again); a missing or broken signature keeps it on List 1 as REVIEW. In a protected area the signature is the second proof, unless the folder pass named the file unique or the folder holds user content. ZIP-based packages (`.hpi`, `.nupkg`, `.vsix`, `.whl`, `.war`, ...) and PE files under other names (`.acm`, `.ds`, `.ax`, `.mui`, `.pyd`, ...) are not an extension mismatch. A `.dll` gets the same check and the same outcome. `.sys`, `.efi` and other PE types are not signature-checked. A file in a folder `X\` next to an archive `X.zip`, `X.7z` or `X.tar` (or in the archive's own folder, when the members sit under a top folder `X\`, as "Extract here" leaves them) that has the same path and size as one of its members is a List 2 candidate: the archive, which never reaches List 2 itself, still holds it. For `.zip` and `.7z` the content pass also compares the file's CRC32 with the member's: when it agrees the copy is a fact (confidence 1.0, a second proof in a protected area); when it differs the file was changed after unpacking and is not matched. A `.tar` keeps no checksum, so path and size give confidence 0.95, subject to every safety rule. A model KEEP wins over this rule. The archive's reasons say how many unpacked files on List 2 rely on it, so it is not deleted with them. A file under a build folder (`bin`, `obj`, `Debug`, `Release`, `x64`, `x86`, `Win32`, `ARM64`) whose parent folder holds a `.sln`, `.vcxproj`, `.csproj`, `.vbproj` or `.fsproj` is build output: a List 2 candidate by rule, also inside a protected area such as `source\repos`, and never sent to the model. Personal-type files there (a photo or database an app wrote into `bin\Debug`) keep their own review path; a compiler `.obj` counts as build output, not as a 3D model. `.doc`, `.xls`, `.ppt`, `.pst`, `.7z` and `.rar` stay on List 1 as REVIEW.

OCR and video metadata are optional. Install [Tesseract](https://github.com/UB-Mannheim/tesseract/wiki) on Windows with the Polish and English language data, put `tesseract.exe` on `PATH`, then `uv pip install -e ".[ocr]"`. Install FFmpeg the same way if you want `ffprobe` duration and codec info. When either program is missing, the scan still finishes and `extraction.md` says so.

## Reviewing and exporting files

Open a page that listens only on this computer. It can start a scan, record which files you want to keep, and export files to another disk. It has no way to delete, move, or rename anything on the scanned disk.

```text
DataKeepr ui --out E:\audit
DataKeepr ui --out E:\audit --port 8765
DataKeepr ui --out E:\audit --source D:\ --model qwen3-4b --model-pass2 qwen3-8b [--sha256 all|lists] [--no-resume] [--no-ai] [--base-url URL] [--batch-size 10] [--timeout 60] [--temperature 0] [--temperature-pass2 0] [--parallel-requests 1] [--io-workers 4] [--folder-provider chat|jev] [--jev-model jev-latest] [--api-key KEY]
```

The browser opens at `http://127.0.0.1:8765/`; when another program holds that port, the page takes the next free one up to 8775 and the console prints its address. A `--port` that is taken stops with a message instead. The page answers only itself: a request from another site (another `Host` or `Origin`, or a POST that is not JSON) is refused, so a web page cannot start a scan or an export through it. An output folder without a scan is left untouched; the page says there is no scan in it yet. The scan form uses the same options as `DataKeepr scan`: source, output directory, `--sha256 all|lists`, resume, `--no-ai`, base URL, both model ids, folder labels (pass-2 model or Jev), API key, batch size, timeout, both temperatures, parallel requests and I/O workers. Options given to `DataKeepr ui` fill the form each time the page opens; options left out keep the values the page remembers, and a running scan always shows its own settings. `--api-key` stays in the program and is never sent to the page: a scan uses it when the API key field is empty. Under "Model and extra settings", Load models asks the endpoint which models it serves and offers them in the model fields, and Check sends each model the short test request that the scan sends at its start (no file data). Start runs that scan. Pause holds it after the current file is saved under the output directory, and Continue goes on from there. Stop ends it the way Ctrl+C does: the output database is marked interrupted and a later scan can resume. The page shows whether the scan is idle, running, paused, stopped, finished, or failed, how many files have been processed, the current phase, and errors. A preview pass counts the source files first (`counting` phase), so the console and the page draw a progress bar against a real total: the walk shows files seen so far, the content phase shows files read, and each model pass shows batches finished and the first file of the batch the model is reading; when a phase has no total the bar slides instead. While a phase has a total, the page also shows an estimate of the time left (ETA) and the browser tab title carries the progress. The scanned disk is only read.

### Pages

The sidebar on the left has Scan, Files, Export and Help. Its Collapse button shrinks it to icons, and the Theme button switches between system, light and dark. The details panel next to the file table has an arrow button that collapses it.

### Files

List 1 (KEEP/REVIEW) is shown first. REVIEW files are grouped by why they need a person (a safety rule that blocked a delete proposal, an unsure model, a duplicate, ...): click a group to show only it, and Select all filtered selects the whole group. Each row ends with the reasons the scan recorded. Filter by verdict, owner mark, category, pool, path, extension, size and search text, or switch to the near-threshold set and the other lists. The Extension filter offers the extensions found in the list, each with its number of files. A size is shown next to every count (the lists, the verdict counts, the groups, the filtered total). The table is dense, one line per file; sort it with the column headers, drag the edge of a header to resize a column and double-click the edge to reset it. Items on page is 25, 50, 80 (default), 200 or 500; the server caps a page at 500.

Marks are your own decision per file: keep or not needed. The active row (framed) is the file shown in the details panel; it is separate from the selection (the checkboxes). A click or an arrow key moves the active row only. Select with the checkbox, Ctrl+click, Space, Shift+click (the range from the last clicked row) or Shift with the arrow keys; Ctrl+A and the header checkbox select the rows of this page, and "Select all N filtered" then selects every match. The selection stays when you change page or filters. Mark keep, Mark not needed and Clear mark, in the action bar pinned at the bottom of the page, act on the selected files, or on the active row when nothing is selected. The keys are `k` (keep), `n` (not needed), `u` (clear the mark), `j` or the down arrow (next row), the up arrow (previous row), Shift with an arrow (also select the rows passed over), Space (select or unselect the active row), Ctrl+A (select this page) and Enter (open the details, and expand the panel if it was collapsed); they do nothing while a text field, list or button has the focus. The Owner filter shows marked keep, marked not needed, or not marked. The chips above the list read "Marked keep N · not needed M · REVIEW not marked K"; the last one shows the REVIEW files nobody has marked yet, which is the work left. Hide reviewed (on by default) leaves the marked files out of the list; "Show N hidden" shows them, and a marked row that is listed has a Restore button that clears its mark. A file you mark leaves the list at once and the active row moves to the next one. Choosing a value in the Owner filter overrides Hide reviewed. A mark is stored in the audit database (table `owner_decisions`) with the size and modification time the file had when you marked it. A later scan into the same output folder keeps the marks; a file that changed since is shown as "keep (file changed)" or "not needed (file changed)", so the mark can be looked at again. Marks do not move a file between lists and do not change the scan's verdict; they only decide what the reports show and what the export takes.

The details panel shows every field of the active file's record (where it is, what it is, why it was classified so, the model's answer, copies), your mark with the same three buttons, and a button that copies the path to the clipboard. Export selected, at the right end of the action bar, opens the Export page with Selected files chosen.

The Folders button switches the list to a folder view: the folders directly below the current one with their number of files, size, KEEP, REVIEW and DELETE counts and marks, under the filters in force. Click a folder name to go into it; the breadcrumbs lead back. At most the 1,000 largest folders are shown. The Keep, Not needed and Clear buttons of a folder row mark the listed files below that folder (those that match the current filters); the page asks first, and an earlier mark on those files is replaced.

The browser remembers, under one entry `partition-auditor-ui` of its local storage: the theme, the collapsed sidebar and details panel, Items on page, Hide reviewed, the column widths, the list, the Owner filter and the folder you are in, the scan form (source, SHA-256, resume, no AI, base URL, models, batch size, timeout, temperatures, parallel requests, I/O workers), the export destination and the export format, compression and split size. The output folder and the API key are not remembered. These remembered copies stay in the local storage of this browser on this computer; the scan and export choices are sent to the program when you start a scan or an export.

Rebuild reports (or `DataKeepr report --out E:\audit`) rewrites the report files from the database with the marks: `files.csv` gets an `owner_decision` column, `keep_review.md` shows "Owner: keep" or "Owner: not needed" under a marked file, `report.md` has the line "Marked by the owner", and `summary.json` has `owner`. It also rewrites the other reports and `inventory.md`. It is refused while a scan is running or paused, and `report` must not be run while a scan writes to the same folder. The scanned disk is only read for it (thumbnails).

### Export

The Export page copies files to another disk. Nothing is preselected: choose which files, and a destination, before Start export is enabled. The choices are:

- List 1 without "not needed": List 1 minus the files marked not needed, plus every file marked keep.
- KEEP only: the files with the KEEP verdict, plus the files marked keep, minus those marked not needed.
- Selected files: exactly the files you selected on the page.

Each choice shows its number of files and size. The destination must not be inside the scanned partition, and the destination drive must have room for the export; otherwise it is refused before anything is written. It is also refused when nothing matches the choice, when a scan is running (an export and a scan never run at the same time), and, for 7z, when 7-Zip is not installed. The export runs in the background and goes on when the page is closed; the page shows files and size done, an estimate of the time left, and the files that failed.

Format Folder: files keep their relative path and timestamps, and each copy is checked with SHA-256. Run the export again to skip files that are already identical at the destination; this also resumes a stopped export. The manifest `_partition_auditor_export.csv` (relative path, size, modification time, verdict, category, owner decision, SHA-256, status) goes to the destination root, and the log `copy_log.csv` stays in the audit folder. Stop ends the export after the file in progress.

Format 7z: one new non-solid archive `partition-audit-YYYYMMDD-HHMMSS.7z` in the destination, built by 7-Zip. Compression is fast (default), normal or store; Split into (for example `4g`) makes volumes `.7z.001`, `.7z.002`, ... After building, the archive is tested with `7z t` and its listing is compared with the audit: a file missing from the archive is failed, a file with another size than the audit is changed (it changed since the scan). The manifest is inside the archive too, and `partition-audit-YYYYMMDD-HHMMSS.csv` next to it lists every file with its status. Stop deletes the unfinished archive, and an archive that fails its test or listing is deleted as well. The archive has no password. 7-Zip is run only with `a` (a new archive at the destination), `t` and `l`; it never writes to the source, and the scan still only lists archives.

The same from the command line, without the page:

```text
DataKeepr export --out E:\audit --to F:\rescue --select list1|keep [--format folder|7z] [--compression fast|normal|store] [--volume-size 4g]
```

`--select` is required (there is no default); `list1` and `keep` mean the same as the first two choices above (there is no command line equivalent of Selected files). A progress line is printed every 2 seconds. Exit codes: 0 when nothing failed; 1 when some files failed or changed since the scan, or the export failed after it started; 2 when the export was refused (a destination inside the source, not enough free space, 7-Zip missing for 7z, nothing to export, an invalid option, or no scan database under `--out`); 130 after Ctrl+C, which stops the export the way Stop does.

## Running on Windows 11

Do a dry run on a small folder before the old Windows partition. The program only reads that folder. All reports go to a different disk.

```text
uv venv --python 3.12 .venv
.venv\Scripts\activate
uv pip install -e ".[dev]"
DataKeepr scan C:\Temp\audit-sample --out E:\audit-sample --no-ai
```

Open `E:\audit-sample\report.html`. Check that List 1 contains the personal files you expect and that List 2 does not. When that looks right, scan the real partition. Point `--out` at a disk that is not the one being scanned, and leave enough free space for the database and reports.

```text
DataKeepr scan D:\ --out E:\audit --base-url http://127.0.0.1:8888/v1 --model qwen3-4b --model-pass2 qwen3-8b
DataKeepr scan D:\ --out E:\audit --folder-provider jev   # folders labelled by Jev, files by the pass models
```

Ctrl+C or closing the window stops the run and marks it interrupted. Start the same command again to resume: files already stored are not read a second time, and the finished database matches a run that was not stopped. `kill -9` cannot flush the last file, but the next resume still continues from the last committed record. If `E:\audit\database\file_audit.sqlite` is corrupt or locked, or the output disk is full, the scan stops with an error and does not change `D:\`.

A larger synthetic benchmark is opt-in and is not part of the normal test run:

```text
set PARTITION_AUDITOR_SCALE_FILES=100000
.venv\Scripts\python -m pytest tests/test_scale.py -q
```

### Standalone DataKeepr.exe

`uv pip install -e ".[build]"` then `.venv\Scripts\python packaging\build.py` builds a one-folder `dist\DataKeepr\DataKeepr.exe` with a console window that works without Python installed. An editable `rules\` folder sits next to the exe; the web page and the rule YAMLs are bundled. Double-clicking the exe (no arguments) opens the local page on `%LOCALAPPDATA%\DataKeepr\audit`; `DataKeepr.exe help` and the other commands work as in the source checkout. `build.py` also copies the folder to a scratch directory and checks `help`, a scan against the source build, the page and a Jev check with no key there. The exe is not signed, so Windows SmartScreen may warn.

## Tests

OCR and video metadata are optional. Install [Tesseract](https://github.com/UB-Mannheim/tesseract/wiki) on Windows with the Polish and English language data, put `tesseract.exe` on `PATH`, then `uv pip install -e ".[ocr]"`. Install FFmpeg the same way if you want `ffprobe` duration and codec info. When either program is missing, the scan still finishes and `extraction.md` says so. Model selection and `list-models` belong to a later stage.

## Tests

```text
.venv\Scripts\python -m pytest
```
