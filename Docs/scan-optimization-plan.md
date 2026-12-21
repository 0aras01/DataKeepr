# Scan optimization plan

Status 2026-12-21: the items marked **Done** were checked against the code. Items without a mark were not checked or are not built.

## 1. Scanner I/O
- Compute the quick hash from the file size plus the first and last 64 KiB instead of reading the whole file. The 4 KiB header stays the source for type detection, and the partial hash keeps collisions low enough for duplicate detection and the AI cache. **Done.**
- Write scan records to SQLite in batches of 500 to 2000. Each batch is one transaction, so the per-file commit and the per-file FTS delete and insert no longer happen on every record. **Done.**
- Call `FindStreams` only when the attributes or the extension suggest an alternate stream. Directory handles are opened only when directory metadata is actually needed.
- Use the `\\?\` prefix for ordinary file opens, not only for NTFS metadata reads. This covers long paths and names that end with a space or a dot.
- Defer full reads and content extraction for known system and skip paths, while still inventorying those files and reading their headers. `Windows\`, WinSxS, `$Recycle.Bin`, `node_modules`, and `.git` stay in the inventory, and `$I` files in the Recycle Bin still have their headers read for the original path.

## 2. Content extraction
- Add a per-file timeout to extraction, including PDF parsing. The existing 32 MB size cap stays, and a file that exceeds the timeout is stored as `metadata_only`.
- Run extraction with 2 to 4 workers and a limit on outstanding reads. The work is mostly waiting on disk, so a small pool helps without flooding a nearly full drive.
- Generate thumbnails only for images on List 1, or on demand from the HTML report. The current cap of 200 JPEG and PNG previews stays in place.
- Pass the header already read by the scanner to the extractor. The extractor then does not reopen the file just to inspect the first bytes.
- Skip content extraction for binaries and Chromium resources such as `locales\*.pak`, `*.dll`, and `*.exe`. `.exe`, `.dll`, and `.sys` are already skipped, and `.pak` is added so ZIP-like resources are not listed as archives.

## 3. Reports
- Write `keep_review.md` and `report.html` as a summary with folder totals and a top-N sample when a list has tens of thousands of rows. The full list remains in `files.csv` and the SQLite database.
- Add `partition-auditor report --out` so reports can be generated after the scan. The scan itself can finish without building the large Markdown and HTML files. Done (2026-12-20): `partition-auditor report --out AUDIT` and the "Rebuild reports" button rewrite the report files from the database, including the owner's keep / not needed marks.
- Add `--reports minimal|full`, with CSV always written and Markdown inventory optional. `files.csv` and the FTS index are enough for lookup when the Markdown inventory is not needed.

## 4. Database
- Keep WAL and `synchronous=NORMAL` as they are, and do not switch back to `FULL` on close. These settings are already enabled for the scan.
- Update the FTS index once at the end of a pass instead of on every upsert. Search stays available after the scan, without rebuilding the index for each file.
- Keep resume based on a path that was already stored, and add a check of `mtime`, size, and `file_id` only when detecting changed files matters. On an old partition that is not being modified, skipping by path is already the cheaper option.
- Add indexes on `scan_error` and on `(list_, confidence)` for later queries. The path index already exists through `UNIQUE(path)`.

## 5. Parallelism
- Use one thread to walk the tree, 2 reader threads by default, and one thread to write SQLite. Outstanding reads are limited so a disk that is 99% full is not thrashed by parallel seeks.

## 6. Work modes
- Add `--fast` for metadata and the magic header, with no extraction, thumbnails, or AI. The header is still read so type detection and mismatch checks remain available. **Done.**
- Keep the current `--no-ai` behavior as `--standard`, which extracts selected file types. This stays the default scan.
- Add `--full` for SHA-256 of every file, AI classification, and thumbnails. This is the overnight audit.
- Add `--paths-from` to scan selected subtrees or globs. This makes repeated trial scans cheaper than walking the whole partition.

## 7. AI
- Do not send the model files that the rules have already decided, such as system roots and exact extension rules. Hard safety blocks still run before a file can become a deletion candidate. **Done.**
- Keep the existing AI cache keyed by quick hash, model, and prompt version, and add a path pattern to the key. The same content in a different folder can then keep a different verdict. **Done in another form: the key is a hash of everything the model is shown about the file (`classifier._input_key`), the path included.**
- Send the model a short set of signals instead of the full content sample when the path and type already describe the file. Larger batches are measured before the default of 20 is raised, because bigger batches can break JSON output.
- Keep the second pass limited to uncertain results. It already runs only for files that the first pass did not finish confidently.

## 8. Observability
- Log progress and an ETA with files per second and the current phase: walk, extract, decide, or report. A long scan then shows which phase is running.
- Store phase timings in `summary.json` as `scan_s`, `enrich_s`, `decide_s`, and `report_s`. These numbers show where the time went after the run. **Done as `phase_timings` and `scan_mode` in `summary.json`, with the same numbers in `logs/scan.log`.**

## 9. Quick wins
- Compute the quick hash without reading the whole file, and write database records in batches with FTS deferred to the end of the pass. These are the first changes because they target the full-file read and the per-file transactions.
- Add `--fast` without content extraction and without thumbnails. A disk map can then be produced without the slower content steps.
- Skip content reads for binaries, `locales\*.pak`, and `*.dll`. These files do not need text extraction to be classified by path and type.
- Always write CSV, and make Markdown and HTML optional. Large list reports stop dominating the end of the scan.
- Write phase timings to the log. The next run on Windows can then be compared phase by phase. **Done.**

## 10. Medium term
- Add the two-pass scan and early path rules after the quick wins are measured. The first pass still inventories every file and reads headers.
- Add the writer thread and a small pool of readers after the single-threaded timings are known. The reader count stays low on a nearly full disk.
- Defer FTS updates and load HTML rows lazily or by page. Large reports stay usable without being built in full during the scan.
