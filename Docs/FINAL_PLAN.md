# Partition Auditor — Final Project Plan
## AI-assisted safety audit of an old Windows 10 partition before deletion

**Purpose.** Scan an entire partition that still holds an old Windows 10 installation, find every file that may contain private or otherwise valuable data that was never migrated, and produce reports the user can act on. The program produces exactly two working lists plus one auxiliary register:

1. **List 1 — KEEP / REVIEW**: files that may contain personal data worth rescuing — photos, videos, documents, projects, archives, mail stores, game saves, exports, keys, application profiles — in short, anything that is not clearly a system component or a redundant internet download.
2. **List 2 — DELETE_CANDIDATE (> 90 %)**: files for which the combined evidence (deterministic rules plus AI) indicates, with a confidence of at least 90 %, that they hold no personal or unique data.
3. **Register 3 — UNSCANNED / ERRORS**: files that could not be read, parsed or classified reliably (access denied, encrypted, corrupted, unsupported, reparse points, Recycle Bin contents).

Nothing on the scanned partition is ever deleted, moved, renamed or modified by the program. List 2 is a list of *candidates*; the decision to delete and the deletion itself happen later, outside the program, after a human review (see §18).

**Scope of this document.** This plan merges the two earlier drafts in this directory — `PLAN.md` ("Odsekwestrator partycji") and `plan_bezpiecznej_analizy_partycji_windows10.md` — keeping the strongest parts of each. Where the two drafts disagreed, the resolution is recorded in §19. The result is consistent with the short product description in `IDEA.md`.

---

## 1. Guiding principles

1. **Rescuing data comes first.** The objective is not to maximize the number of files marked for deletion but to make sure nothing valuable is lost. Every ambiguous file lands on List 1 or in Register 3.
2. **Deterministic before probabilistic.** Cheap, auditable rules resolve roughly 95 % of files (system files, caches, obvious personal documents). The language model only ever sees the ambiguous remainder.
3. **The program never deletes.** Not even files rated above 90 %. Version 1.0 has no delete function at all.
4. **An unreadable file is not a worthless file.** Encryption, corruption, an unsupported format or a denied access never qualify a file for List 2.
5. **Location is a hint, not proof.** Private data can live inside `AppData`; `Downloads` can hold irreplaceable documents. "Downloaded from the internet" by itself never qualifies a file for deletion.
6. **Everything is recorded.** Every classification stores its evidence, the version of the model and the rule set, and a human-readable reason.
7. **AI proposes, rules dispose.** Hard safety rules override the model — in both directions: a model verdict of `DELETE` cannot promote a protected file to List 2, and a model verdict of `KEEP` does not stop a verified system duplicate from being listed.

---

## 2. Safety rules (non-negotiable)

1. **Read-only access.** No write operation of any kind on the scanned partition: no index, no logs, no temporary files, no thumbnails, no SQLite journal files. Source files are opened read-only only (and browser-history SQLite files with `mode=ro&immutable=1`, so that no `-journal` is created next to them). Where possible the partition is also mounted read-only at the OS level (second system or Live USB).
2. **Results outside the source.** The database, reports, extraction cache and logs live on a different partition or disk chosen by the user. The program verifies that the output directory is not located under the scanned root before it starts.
3. **No deletion, move or rename by the program.** Also not for files rated above 90 %. The export may run 7-Zip (`7z a`, `7z t`, `7z l`) to create a new archive at the destination chosen by the user, never inside the source; 7-Zip never writes to the source. The scan itself still only lists archives.
4. **No execution of content.** Never run executables, scripts, macros, installers or DLLs from the partition; never invoke shell handlers or file associations. Files are only parsed as data.
5. **Safe extraction.** Archives are listed, not unpacked. If unpacking is ever needed, it goes to a sandbox on the output disk with hard limits (maximum entries, maximum uncompressed size, no path traversal, no symlink following) — zip-bomb protection.
6. **Respect permissions.** Never take ownership of files and never modify ACLs. A file that cannot be read is recorded as `UNSCANNED_ACCESS_DENIED`.
7. **Do not follow links.** Symlinks, junctions and other reparse points are recorded together with their target, but the target is never scanned; this also prevents loops. The scanner never leaves the indicated partition.
8. **Do not trust names and extensions.** The file type is recognised by its signature (magic bytes); an extension/content mismatch is itself recorded as a signal.
9. **An error is not evidence of no value.** Encrypted, damaged, unsupported or unreadable files go to Register 3 and List 1 (`REVIEW_UNSCANNED`), never to List 2.
10. **Audit trail.** Record the program version, model name and quantization, prompt version, rule-set version, scan start/end time, source root, and the evidence behind every classification.
11. **Support later verification.** Every List 2 entry carries path, size, dates, SHA-256 (when computed), reason, confidence and the status of the safety rules, so that a later deletion step can re-verify each file before removing it.
12. **Preserve original paths.** Paths are stored exactly as found (long paths beyond `MAX_PATH`, original casing, trailing dots/spaces, Polish diacritics). No normalisation that loses information.
13. **Local by default.** All AI, OCR and embedding work runs locally; no file content is sent to cloud services unless the user explicitly enables an API backend.
14. **Scanning is not a backup.** If the disk may be failing, make a sector-level image first. Running the scan with networking disabled is recommended.

---

## 3. Environment and assumptions

| Item | Assumption |
|---|---|
| Host | Windows 11, Python 3.12+, native Windows worker |
| Source | Drive letter indicated by the user (`D:\`, `E:\`, …) holding the remains of Windows 10 |
| Coverage | Whole partition, including hidden files and folders, everything the user has access to |
| Scale | From a few thousand to more than 100 000 files |
| Languages | Primarily Polish documents; English and other languages detected automatically |
| AI hardware | Intel Arc Pro B50 (VRAM to be confirmed by benchmark); CPU fallback must exist |
| Output | Separate disk/partition chosen by the user |

---

## 4. Architecture

### 4.1 Modules

1. **Scan Controller** — takes the drive letter and output directory, validates that the output is outside the source, stores the scan configuration, and supports resuming an interrupted scan (progress is persisted in SQLite).
2. **Filesystem Scanner** — recursive enumeration with `os.scandir`, including hidden and system entries; records size, allocated size, timestamps, attributes, reparse points, access errors, and the NTFS file ID (used for hard-link de-duplication). Never follows links.
3. **NTFS Metadata Collector** — reads Windows-specific signals: attributes (hidden/system/read-only/offline/reparse), owner SID, the `Zone.Identifier` alternate data stream and the list of other ADS names, hard-link count. Uses `win32security` and `CreateFileW` with `:Zone.Identifier:$DATA`.
4. **Registry App-Map Builder** — parses the *offline* registry hives of the old installation (never `reg load`): `D:\Windows\System32\config\SOFTWARE`, `D:\Users\<user>\NTUSER.DAT`, `D:\Users\Default\NTUSER.DAT` with the `python-registry` library. Keys `Uninstall`, `App Paths`, `RegisteredComponents` (optionally `SharedDLLs`) yield the map *application → install location / publisher / version*, used to confirm ownership of `Program Files` and `ProgramData` directories and to recognise application data folders. Where browser profiles exist on the partition, the download history (Chrome/Edge `History`, Firefox `places.sqlite`) supplements the `Zone.Identifier` signal.
5. **File Type Detector** — identifies the format from magic bytes, flags extension/content mismatches, recognises executables, documents, media, archives and unknown types.
6. **Metadata Extractor** — EXIF (`Pillow`/ExifTool), ID3 (`mutagen`), Office/PDF properties, video metadata (FFprobe). Read-only; metadata is treated as a hint, not as fact.
7. **Content Extractor** — text from PDF, DOC/DOCX/ODT/RTF, XLS/XLSX/ODS/CSV, PPT/PPTX/ODP, TXT/MD/HTML/XML/JSON; OCR (Tesseract `pol` + `eng`) for scans and images of documents; archive content *listing*; manifests of code projects; optional local vision model for photos; optional local transcription for audio/video. Every extraction has a time and size limit and reports its status (`full` / `partial` / `metadata_only` / `failed`).
8. **Duplicate & Similarity Analyzer** — xxHash64 quick hash for identical files, NTFS file ID for hard links, SHA-256 for the final lists (configurable: all files), perceptual hash (pHash/dHash) for similar images, optional BGE-M3 embeddings for near-duplicate documents. Never assumes that a similar file is redundant.
9. **AI Classifier** — two-pass classification with a local LLM, validated JSON output, result cache keyed by (what the model is shown about the file, pass, model, prompt version).
10. **Rules & Decision Engine** — assigns every file to a triage pool, applies the hard overrides of §9.1, enforces the conjunctive conditions for List 2, and produces List 1, List 2 and Register 3.
11. **Report Generator** — Markdown, CSV, JSON and a static HTML report with thumbnails (Jinja2), plus the SQLite database.

### 4.2 Data flow

```text
Source partition (READ-ONLY, no writes of any kind)
        |
        v
Filesystem Scanner ---> NTFS Metadata Collector ---> File Type Detector
        |                                                        |
        |                 Registry App-Map Builder ---------------+
        v                                                        |
Rules & Decision Engine — triage pass (deterministic) <-----------+
        |
        +--> Pool A  system / cache by rule  ------------------------+
        |                                                            |
        +--> Pool B  personal by rule (protected folders, types) ---+|
        |                                                            ||
        +--> Pool C  ambiguous                                       ||
                     |                                               ||
                     v                                               ||
          Metadata Extractor ---> Content Extractor                  ||
                     |                                               ||
                     v                                               ||
          Duplicate & Similarity Analyzer                            ||
                     |                                               ||
                     v                                               ||
          AI Classifier (pass 1: cheap, pass 2: strong)              ||
                     |                                               ||
                     +----------------+------------------------------+
                                      v
                    Rules & Decision Engine — final pass
                    (hard overrides §9.1 + conjunctive List 2 check)
                                      |
              +-----------------------+------------------------+
              v                       v                        v
        List 1 KEEP/REVIEW     List 2 DELETE_CANDIDATE   Register 3 UNSCANNED
              |                       |                        |
              +-----------------------+------------------------+
                                      v
                              Report Generator
                                      |
                                      v
                    reports + database on ANOTHER disk
```

---

## 5. Phase A — Filesystem scan and metadata harvesting

### 5.1 Record stored for every file

| Field | Why it matters |
|---|---|
| Full original path (long-path aware), name, extension | basic classification |
| Size, allocated size | statistics; sparse / placeholder detection |
| `mtime` / `ctime` / `atime` | `ctime` close to the OS install date suggests an installation artefact |
| NTFS attributes: hidden, system, read-only, offline, reparse point | system files; OneDrive placeholders |
| NTFS file ID, hard-link count | de-duplication of WinSxS ↔ System32 hard links |
| Owner SID | `Users\…` vs `SYSTEM` / `TrustedInstaller` |
| `Zone.Identifier` ADS (ZoneId, HostUrl, ReferrerUrl) and other ADS names | "downloaded from the internet" marker |
| Magic bytes (first 4 KB) | verifies whether the extension is lying |
| Entropy of the first KB | binary vs. text; encrypted or compressed content |
| xxHash64 quick hash | fast de-duplication; comparison with WinSxS |
| SHA-256 (configurable: final lists only, or all files) | evidence for later verification |
| Extraction status | `none` / `metadata_only` / `partial` / `full` / `failed` |
| Access error code | `UNSCANNED_ACCESS_DENIED` etc. |

### 5.2 Registry-derived application map

The map answers "which files belong to an installed application?". It is built once per scan from the offline hives (§4.1, module 4) and stored in the database. Applications without a registry entry (portable apps, games with custom launchers) are *not* covered by the map — which is why absence from the map is never a reason for deletion.

### 5.3 Known roots and protected areas

**System roots** (candidates for Pool A, see §6.1):

`Windows`, `Program Files`, `Program Files (x86)`, `ProgramData` (partially — requires analysis, not wholly system), `$Recycle.Bin`, `System Volume Information`, `Recovery`, `WinSxS` (inside `Windows`), `pagefile.sys`, `hiberfil.sys`, `swapfile.sys`, Windows Update download folders.

**Protected areas** (never treated as cache, always analysed; List 2 only with a second proof, §9.3 point 4):

`Users\<name>\Desktop`, `Documents`, `Pictures`, `Videos`, `Music`, `Downloads`, `Favorites`, `OneDrive`, `AppData` (Local and Roaming), application data and profile folders, `ProgramData` subfolders of unknown origin, and *custom top-level folders* such as `D:\Backup`, `D:\Projekty`, `D:\Dane`. The user can add further protected paths in `rules/protected_paths.yaml`.

Even inside system roots, unusual files and folders (a personal-type extension, a folder that matches no application in the registry map) are detected and routed to review.

---

## 6. Phase B — Deterministic triage (no AI)

Every file is first assigned to one of three pools by rules. Pool membership decides whether the AI is consulted at all.

### 6.1 Pool A — near-certain DELETE candidates by rule

All of the following must hold: the file lies under a system root **and** (its owner is `SYSTEM`/`TrustedInstaller` **or** it matches the registry application map **or** its signature is a known system binary) **and** it carries no personal-type signature (§6.2) **and** it is not a reparse point or offline placeholder.

Typical contents:

- `Windows\**` as a whole, including `WinSxS`, `SoftwareDistribution`, `Temp`, logs;
- `Program Files\**`, `Program Files (x86)\**` and `ProgramData\<vendor>\**` when owner and registry map agree;
- caches: `AppData\Local\Temp`, browser caches, thumbnail caches, `CrashDumps`, DirectX shader cache;
- `System Volume Information`, paging / hibernation files;
- PE32 / DLL / MSI / driver files with a `ctime` close to the install date under system roots;
- files whose quick hash or file ID is identical to a known system file (hard links, WinSxS duplicates).

Pool A files become List 2 entries *without* AI, but still pass through the hard overrides of §9.1.

### 6.2 Pool B — near-certain KEEP by rule

Files under `Users\<name>\…` or a custom protected folder that are **not** covered by the application map **and** have a personal type or location:

- multimedia: `jpg jpeg heic raw nef cr2 arw dng mov mp4 avi mkv flac mp3`
- documents: `doc docx xlsx xls pdf pptx odt ods odp md txt csv rtf epub mobi azw3 srt`
- graphics and design: `psd ai xd sketch fig blend obj stl`
- code and projects: `sln csproj py js ts java c cpp h php rb go rs json` (and project manifests such as `package.json`, `requirements.txt`, `.git`)
- keys and credentials: `ppk pem key p12 kdbx`
- financial and mail: `qdf qbo ofx ftx` (bank exports), `pst ost mbox eml msg`
- databases and catalogues: `sqlite db accdb`, Lightroom catalogs (`.lrcat`), game saves, chat exports (WhatsApp / Telegram / Discord)
- archives: `zip 7z rar tar gz` in protected folders
- files without extension or with an unusual extension are *not* in Pool B — they go to Pool C.

Pool B files become List 1 entries (`KEEP_HIGH_VALUE` or `REVIEW_POSSIBLE_VALUE`, depending on type) without AI.

### 6.3 Pool C — ambiguous, routed to AI

Everything else. Typically: `AppData\Roaming\<…>`, `AppData\Local\<…>` outside caches, `ProgramData` folders of unclear origin, files in `Users` that carry the download marker, folders with unrecognisable names, files without extension, files whose extension does not match their content.

**Folder pass (2026-12).** Before the file passes, the pass-2 model sees each folder that holds a Pool B/C file once, as a listing of names, sizes and dates, and returns its role (`user_content`, `reproducible`, `mixed`, `unknown`), a short description and the unique items. The role is context in every file prompt and a brake: it can hold a model DELETE for review, never move a file to List 2. Pool A files are not sent to the model at all. Design: `Docs/superpowers/specs/2026-12-18-folder-pass-design.md`.

### 6.4 Never classified as redundant by rule alone

- the contents of `Users`, `Desktop`, `Documents`, `Pictures`, `Videos`, `Downloads`, `AppData`;
- PST/OST files, databases, browser profiles, backups and archives;
- files without extension or with an unusual extension;
- files in user folders even when they look technical;
- files of unknown origin;
- encrypted, damaged or unreadable files.

---

## 7. Phase C — Content and metadata enrichment

Enrichment runs for Pool C files and for Pool B files that need a summary for the report. Limits per file: text sample up to 2 KB (more is summarised, not copied into the prompt), a fixed page / sheet / slide cap for documents, a time-out, and a hard upper bound on OCR pages. Long documents are chunked and the relevant information is detected across the whole document, not only in the first page. Visual analysis and transcription run only when metadata and OCR cannot decide a file.

The result of enrichment is an *evidence packet* per file: detected type, language, author/title/date fields, a short text sample or summary, archive listing, project name, and the extraction status.

---

## 8. Phase D — AI classification

### 8.1 Context given to the model

For each Pool C file the prompt contains:

1. path, size, dates, attributes, owner;
2. the `Zone.Identifier` status (downloaded / installed / created locally) and, when available, the download history entry;
3. **sibling context** — the aggregate of file types in the same folder and one level up (e.g. "120 `.CR2` + 12 `.xmp` files in the same folder" → raw photos, not system files);
4. a content sample: up to 2 KB of text for text-like files, or magic-bytes description plus EXIF/ID3 metadata for media, or the archive listing;
5. the application name from the registry map, when the folder matches one;
6. the detected language.

### 8.2 Two-pass classification

- **Pass 1 (cheap).** A heuristic scorer or a small local model (e.g. a 4B-class model) evaluates every Pool C file. Files that land clearly in the KEEP or DELETE band with no safety-rule conflict are finished; everything in the uncertain band goes to pass 2.
- **Pass 2 (strong).** A larger local model (Qwen3-8B Q4_K_M, or bigger if the benchmark on the Arc B50 allows it) re-evaluates only the uncertain files, with few-shot examples drawn from the calibration set (§13).
- Requests are batched (20–50 files per request for the local model; larger batches are acceptable for an API backend), temperature 0. The pass-2 model, which also runs the folder pass, may get its own temperature (`--temperature-pass2`) when the pass-1 model accepts only its default; repeatable decisions need a pass-2 model at 0.
- Results are cached by what the model was shown (the file's prompt context and the pass), model and prompt version, so an answer is reused only for unchanged input: a copy in another folder or a sample read better by a newer extractor is asked again. A resumed scan does not ask again about files it already finished.
- Requests may run side by side (`--parallel-requests`, 1-8, default 1). Worker threads only call the model; the scan's own thread applies the answers in batch order and alone writes the database. A local single-GPU server gains nothing; a remote gateway can usually take 4. HTTP 429/503 with `Retry-After` waits what the server asks, at most 60 s. Every request is counted by phase, model and failure type in `summary.json` (`model_requests`) and `logs/scan.log`.

### 8.3 Response schema

```json
{
  "path": "D:\\Users\\Jan\\Documents\\umowa.pdf",
  "detected_type": "PDF",
  "language": "pl",
  "category": "legal_document",
  "summary": "A service contract with annexes.",
  "contains_personal_data": true,
  "contains_financial_or_legal_information": true,
  "contains_unique_user_content": true,
  "origin_assessment": "probably_user_document",
  "content_read": "full",
  "verdict": "KEEP",
  "confidence": 0.98,
  "future_value": 9,
  "reusability": 8,
  "reasons": ["The document contains contract terms.", "It may have evidential or legal value."],
  "uncertainties": []
}
```

`category` is one of: `personal_photo | personal_video | document | financial_document | legal_document | medical_document | code_project | design_project | archive | mail_store | database | app_data | game_save | browser_profile | download | system | cache | unknown`.

`verdict` is `KEEP | DELETE | REVIEW`; `confidence` is 0–1; `content_read` is `full | partial | metadata_only`.

### 8.4 Validation

The answer must pass JSON-schema validation. Invalid JSON, missing required fields, out-of-range values, or self-contradicting answers (for example `contains_personal_data = true` with `verdict = DELETE`) send the file to `REVIEW`, never to List 2.

### 8.5 Local model stack

| Role | Proposed model | Note |
|---|---|---|
| Strong classifier (pass 2) | Qwen3-8B, Q4_K_M | via llama.cpp; SYCL backend for Intel Arc after a benchmark on the B50 — do not assume compatibility without a test; Vulkan / CPU fallback |
| Cheap classifier (pass 1) | smaller Qwen3 variant or heuristic scorer | |
| Embeddings (optional, near-duplicate documents) | BGE-M3 (multilingual) | |
| OCR | Tesseract with `pol` + `eng` | |
| Optional photo analysis | local vision model | only for files that metadata and OCR cannot resolve |
| Optional transcription | local Whisper-class model | only when justified |

The model runs locally so that no file content leaves the machine and no token cost accrues. An API backend remains a plug-in option that the user must enable explicitly.

---

## 9. Phase E — Decision engine

### 9.1 Hard overrides (applied after rules *and* after AI)

| Condition | Outcome |
|---|---|
| Personal-type file (RAW, PSD, PST, mail store, database, code project, document PDF, …) **anywhere**, including `AppData` and system roots | never List 2; at most `REVIEW` |
| File under `Windows\`, `WinSxS\` or `System Volume Information` with a matching system signature and no personal-type signal | List 2 without AI |
| OneDrive placeholder, reparse point, offline attribute | Register 3 (`UNSCANNED_REPARSE_POINT`), never List 2 |
| Access denied, read error, encrypted or corrupted file | Register 3, never List 2 |
| Extension / content mismatch | never List 2 by rule; goes to AI |
| Identical copy (same size and full SHA-256) of a file that stays on List 1 | List 2 with a reference to the kept copy, whatever its type (owner decision 2026-12-20). The kept copy is a KEEP file before a REVIEW one, then one not named like a copy (`x (1)`, `x - Copy`) and not on the Desktop or in Downloads; its reasons say how many copies went to List 2. Copies inside a project, a repository or a system tree stay where they are. Without a full digest for every copy (fast mode, a read error) a copy of a List 1 file stays on List 1, flagged `REVIEW_DUPLICATE` |
| Duplicate of a known system file (WinSxS hard link, identical system binary) | List 2 with reason "duplicate of system file" |
| AI response fails validation | `REVIEW` |
| `$Recycle.Bin` | contents enumerated with original paths (from the `$I*` files) and listed in Register 3 / a dedicated REVIEW section; the user decides |
| Model confidence ≥ 0.90 but any safety rule unsatisfied | List 1 (`REVIEW_POSSIBLE_VALUE`), never List 2 |

### 9.2 List 1 — KEEP / REVIEW

A file lands on List 1 when at least one condition holds:

- it probably contains private data or user-created content;
- it is a financial, legal, medical, family or technical document;
- it is a photo, video, recording or user project;
- it may be a unique version of a document or project;
- it is an archive, database, backup or data export;
- its origin is unclear but it may hold relevant content;
- extraction or classification did not complete reliably;
- the AI detected potential value or could not exclude it.

Sub-categories: `KEEP_HIGH_VALUE` (strong evidence of value), `REVIEW_POSSIBLE_VALUE` (possible value, needs a look), `REVIEW_UNSCANNED` (could not be read reliably), `REVIEW_DUPLICATE` (copy of a List 1 file).

### 9.3 List 2 — DELETE_CANDIDATE

A file may appear on List 2 only when **all** of the following hold:

1. the combined confidence is at least 0.90 (rule-based Pool A entries count as 1.0 with the rule as evidence);
2. type and role of the file were recognised with sufficient certainty;
3. no indication of personal, unique or future value was found;
4. the file is outside every high-risk category (§6.4), and outside every protected area unless a second, independent proof says it can be obtained again (owner decision 2026-12-19): a valid Authenticode signature, a model `DELETE` of at least 0.95 (`protected_area_delete_confidence`) with no uncertainties in a folder the folder pass judged `reproducible`, or a fact read from the file itself (owner decision 2026-12-20): an empty file outside projects and system trees (not a personal type), a certificate without a private key, a shortcut that only starts a program, a NuGet package signed by the nuget.org repository, a Jenkins plugin whose manifest names the Jenkins project, an identical copy (SHA-256) of a file that stays on List 1, or a copy of an archive member next to it whose CRC32 agrees. Apart from the facts, a file the folder pass named unique, a `user_content` folder and the Visual Studio caches `.vs`/`ipch` never qualify; build output next to its project already does (rule-based). A fact needs no model answer, so the model's doubts do not hold it back; a certificate that holds a private key is KEEP and a NuGet package without the nuget.org signature is REVIEW;
5. extraction revealed no relevant user content;
6. there are no unresolved conflicts, read errors or uncertainties;
7. the recommendation is backed by concrete, recorded evidence.

Each entry additionally records: the confidence value, the evidence (rule path or AI reasons), the model and rule-set version, and how much of the file was actually read (`full` / `partial` / `metadata_only`).

**The 90 % threshold is a qualification threshold for the candidate list, not a safety guarantee.** The model's confidence is not a calibrated probability until it has been validated on the labelled set (§13). The report therefore shows "model confidence" and "safety rules satisfied" as two separate columns.

### 9.4 Register 3 — UNSCANNED

Statuses: `UNSCANNED_ACCESS_DENIED`, `UNSCANNED_READ_ERROR`, `UNSCANNED_ENCRYPTED`, `UNSCANNED_UNSUPPORTED`, `UNSCANNED_REPARSE_POINT`, `RECYCLE_BIN`. The register is part of the report so that nothing is skipped silently.

### 9.5 Example decisions

| File | Outcome | Reason |
|---|---|---|
| `Users\Jan\Pictures\IMG_20200815.jpg` | List 1 `KEEP_HIGH_VALUE` | Personal photo (EXIF, camera model) |
| `Users\Jan\Documents\umowa.pdf` | List 1 `KEEP_HIGH_VALUE` | Legal document |
| `Users\Jan\Downloads\projekt_dom.zip` | List 1 `KEEP_HIGH_VALUE` | User project archive; download marker irrelevant |
| `Windows\System32\kernel32.dll` | List 2 | Recognised component of the old OS |
| `Windows\Temp\*.tmp` | List 2 | Temporary files; remaining conditions met |
| `Users\Jan\Downloads\instalator.exe` | List 1 `REVIEW_POSSIBLE_VALUE` | Downloaded file may still be needed |
| `AppData\Roaming\Thunderbird\Profiles\…` | List 1 `KEEP_HIGH_VALUE` | Mail profile — protected type |
| `AppData\Local\Microsoft\Windows\Explorer\thumbcache_*.db` | List 2 | Thumbnail cache, regenerable |
| `Users\Jan\AppData\Roaming\GameStudio\saves\slot3.sav` | List 1 `KEEP_HIGH_VALUE` | Game save in AppData — protected by override |
| `Users\Jan\Downloads\setup.exe` with ZoneId = 3, publisher verified, ctime = install date | List 2 (pass 2) | Installer already installed; origin and character certain |
| `backup.pst` | List 1 `KEEP_HIGH_VALUE` | Mail archive |
| encrypted file, unknown type | List 1 `REVIEW_UNSCANNED` | Value cannot be excluded |
| file without extension | List 1 / AI | Unknown type and purpose |
| OneDrive placeholder (size 0, offline flag) | Register 3 | Content not on this disk |

---

## 10. Phase F — Reports

### 10.1 Output directory

```text
FileAudit_YYYY-MM-DD_HH-mm/
├── report.md                     # summary, statistics, versions, errors
├── keep_review.md                # List 1 (all sub-categories)
├── delete_candidates_over_90.md  # List 2
├── unscanned_and_errors.md       # Register 3
├── near_threshold_70_90.md       # files just below the threshold, for optional manual review
├── duplicate_groups.md
├── report.html                   # interactive view with thumbnails, filters, sorting
├── files.csv                     # every scanned file with all fields
├── summary.json
├── scan_config.json
├── logs/
│   └── scan.log
└── database/
    └── file_audit.sqlite         # SQLite + WAL, FTS5 for full-text search
```

### 10.2 Summary content

Number of files and folders found, total size, file count per list and sub-category, number of unclassified files, number of access and extraction errors, number of duplicate and similarity groups, scan duration, and the versions of model, OCR, parsers and rule set. A plain-language headline such as "12 480 files / 87 GB worth rescuing, including 3 200 photos, 410 documents, 22 code projects" goes at the top.

### 10.3 Columns on the lists

Full path; file name and detected type; size; modification and creation dates; category; short summary; confidence; justification; warnings and uncertainties; SHA-256 (when computed); extraction status; "safety rules satisfied" (List 2); duplicate references.

Reports are sortable and filterable by path, size, category, confidence and recommendation. List 1 is grouped by folder and category; the HTML view shows thumbnails for images and inline previews for text documents.

---

## 11. Duplicate and similarity analysis

- Identical files: xxHash64 during the scan; above 256 KiB it samples three windows, so the content pass reads the full SHA-256 of every file that shares size and quick hash with another, and only an equal SHA-256 makes a copy (§9.1). Empty files are never copies of each other. NTFS file ID collapses WinSxS ↔ System32 hard links.
- Unpacked archives: a file in `X/` (or in the archive's own folder when the members sit under a top folder `X/`) next to `X.zip`, `X.7z` or `X.tar` with the same path and size as a member is a copy; the content pass compares its CRC32 with the member's (zip, 7z), and a different CRC32 means the file changed after unpacking. A `.7z` is only listed, by 7-Zip when it is installed (`7z l`, never unpacked), and the archive itself stays on manual review; its reasons say how many unpacked files on List 2 rely on it.
- Similar images: perceptual hashing.
- Similar documents: optional BGE-M3 embeddings with clustering.
- A similar or identical file is **never** declared redundant on that basis alone; the group is reported and the decision follows the rules in §9.1.

---

## 12. Known pitfalls and how they are handled

| Pitfall | Handling |
|---|---|
| Private data inside `AppData` (game saves, Thunderbird/Firefox profiles, Lightroom catalogs, chat exports) | protected-area status + personal-type override (§9.1) |
| `Zone.Identifier` is unreliable — copied files lose it, moved files keep it | the marker is one input among many; AI sees sibling context and content |
| System files inside `Users` (`NTUSER.DAT`, `NTUSER.DAT.LOG`, `AppData\Local\Microsoft\Windows\*`) | registry map + owner + rule patterns; `NTUSER.DAT` is parsed, never listed as personal |
| OneDrive placeholders (reparse points, size 0) | detected via reparse / offline attribute → Register 3 |
| WinSxS ↔ System32 hard links | de-duplication by file ID |
| `$Recycle.Bin` may hold accidentally deleted files | enumerated with original paths, surfaced for the user |
| Zip bombs, path traversal in archives | listing only; sandbox with limits if unpacking is ever needed |
| Junctions pointing outside the partition | recorded, never followed |
| Browser history SQLite files would create journals on the source | opened with `mode=ro&immutable=1` |
| Paths over `MAX_PATH`, Polish diacritics | `\\?\` prefix, UTF-8 throughout, exact path preservation |
| Polish-language documents misclassified by a model tuned for English | `pol` OCR, Polish calibration set, Polish few-shot examples |

---

## 13. Quality assurance and calibration

Before the deletion-candidate list is trusted, a hand-labelled set of about 200 files is prepared from the real partition (or a copy of it), covering: private photos and videos; Polish documents; scans of invoices and contracts; mail and database archives; `AppData` files; projects and backups; installers and caches; unusual extensions; duplicates and document versions; partially damaged files.

**The most important metric: the share of valuable files wrongly placed on List 2. It must be zero on the labelled set.** Every miss leads to a tightening of the rules and to a new few-shot example for pass 2.

Additionally measured: precision of List 2; share of files routed to REVIEW; detection rate for personal data; scan completeness; extraction error rate; analysis time and resource usage (RAM, VRAM, CPU).

---

## 14. Technology stack

| Layer | Technology |
|---|---|
| Language | Python 3.12+ |
| Worker | Native Windows process (CLI). Docker/WSL is not assumed to give correct partition access or Intel GPU acceleration; containers are optional for the API/UI layer only |
| User interface (v1.0) | Command line + static HTML report (Jinja2). FastAPI/React web panel is an optional later addition |
| Database | SQLite + WAL, FTS5 for full-text search |
| NTFS specifics | `pywin32` (`win32security`, `CreateFileW` for ADS), `os.scandir` |
| Registry | `python-registry` (offline hive parsing) |
| Hashing | `xxhash` (quick), SHA-256 (evidence) |
| Metadata / content | ExifTool or `Pillow`, `mutagen`, FFprobe, `python-docx`, `openpyxl`, `pdfminer.six` (Docling optional), Tesseract `pol`+`eng` |
| LLM | Qwen3-8B Q4_K_M through llama.cpp (SYCL on Intel Arc after benchmark; Vulkan/CPU fallback); smaller Qwen3 for pass 1 |
| Embeddings | BGE-M3 (optional) |
| Rules | YAML files under `rules/` |

---

## 15. Repository structure

```text
file-audit/
├── apps/
│   └── windows-scanner/        # CLI entry point, native worker
├── services/                   # Python packages
│   ├── scanner/
│   ├── ntfs_metadata/
│   ├── registry_appmap/
│   ├── file_detector/
│   ├── metadata_extractor/
│   ├── content_extractor/
│   ├── duplicate_analyzer/
│   ├── ai_classifier/
│   ├── decision_engine/
│   └── report_generator/
├── models/
│   ├── llm/
│   ├── embeddings/
│   └── ocr/
├── rules/
│   ├── protected_paths.yaml
│   ├── system_paths.yaml
│   ├── file_types.yaml
│   └── decision_rules.yaml
├── tests/
│   ├── fixtures/
│   ├── scanner/
│   ├── classification/
│   ├── safety/
│   └── reports/
├── config/
├── pyproject.toml
└── README.md
```

---

## 16. Implementation roadmap

### Stage 1 — Safe scanner and inventory
Drive letter and output directory selection; read-only scan including hidden files; metadata and NTFS signals (`Zone.Identifier`, owner, file ID); file-type detection; access-error reporting; resumable scan; CSV/Markdown export.
**Exit criterion:** a scan of a test copy of the partition changes no source file (hash comparison before/after), and the report contains the complete file and error list.

### Stage 2 — Registry app map, content and metadata extraction
Offline hive parsing and application map; document parsers; Polish/English OCR; photo and multimedia metadata; archive listings; detection of application profiles and databases.
**Exit criterion:** the system recognises the types and content of a representative file set, and every extraction error is visible in the report.

### Stage 3 — AI classification and calibration
Benchmark of Qwen3 on the Arc B50; Polish-language quality test; two-pass classification; schema validation; calibration on the labelled set; few-shot refinement; result caching with model version.
**Exit criterion:** on the labelled set the model reaches the agreed quality, no valuable file lands on List 2, and all uncertain files go to REVIEW.

### Stage 4 — Decision rules and reports
Hard overrides; List 1 with sub-categories; List 2 with the conjunctive 90 % check; Register 3; near-threshold section; Markdown, CSV, JSON and HTML reports with thumbnails.
**Exit criterion:** every file has a status and a reason; no file is skipped silently.

### Stage 5 — Safety and performance tests
Test on a partition copy; interruption and resume; access-denied files; damaged and encrypted files; highly compressed archives; junctions and reparse points; hash comparison before/after; RAM, VRAM, CPU and duration measurements at target scale (100 000+ files).
**Measured (2026-12-20).**
- A real 326-file tree without the model: the content pass took 44.9 s, 98% of it pdfminer's text-box grouping on 9 PDFs. Reading PDF text with `LAParams(boxes_flow=None)` brought it to 6.8 s.
- The same tree with the model through a remote gateway, one request at a time: folder pass 32.9 s, classify 425 s for 291 file answers, 91% of the scan.
- `--parallel-requests` on a synthetic 102-file tree through the same gateway (pass 1 `gpt-6-luna`, pass 2 `gpt-6.1-terra`): 198 s with one request at a time (folder pass 17.1 s, classify 175.2 s, 19 requests) and 60 s with 4 (6.4 s and 47.9 s, 18 requests). No request was refused as busy, and every file got the same decision in both runs.
- `benchmark --files 100000 --full`, no model: 172.8 s (578.6 files/s), peak memory 772.7 MB; walk 65.3 s, content 82.9 s, decide 14.7 s, reports 4.9 s. Memory stays under 1 GB, so records are still loaded as whole lists; streaming them waits for a scale where it does not.
**Exit criterion:** confirmed absence of source modification, correct error reporting, stable operation at target scale.

---

## 17. Acceptance criteria for version 1.0

- scans the whole indicated partition without modifying the source;
- covers hidden files and folders, and reports access errors;
- collects `Zone.Identifier`, owner SID, file ID and the registry application map for every scan;
- recognises popular document, photo, video, archive and executable formats;
- handles typical Polish documents correctly (OCR and classification);
- builds List 1 (KEEP / REVIEW) with sub-categories;
- builds List 2 (DELETE_CANDIDATE) only for files meeting every condition of §9.3 with confidence ≥ 0.90;
- routes every uncertain or unreadable file to REVIEW or Register 3;
- records the justification, model version and rule version for every recommendation;
- writes reports and database outside the scanned partition;
- supports resuming an interrupted scan;
- contains **no** deletion functionality in version 1.0;
- achieves zero valuable files on List 2 on the labelled test set.

---

## 18. Future stage (after 1.0): human-reviewed deletion

Deletion is a separate stage and a separate tool, run only after the user has reviewed the reports:

1. **Rescue first.** The user picks exceptions from List 1; selected files are copied to a quarantine folder or — preferably — to an external disk, with hash verification of every copy. Built in: the owner's picks (keep / not needed) are recorded on the review page and carried into the reports, and the export (the page, or `partition-auditor export`) copies the chosen files to a folder, each copy checked with SHA-256, or packs them into a new 7z archive that is tested and compared with the audit.
2. **Dry run.** A script walks List 2 plus the user-confirmed exceptions in dry-run mode and prints what it would remove.
3. **Deletion.** File-by-file removal with a CSV log (path, hash, size, result). Before each removal the script re-verifies size and hash against the report, so that a file changed since the scan is skipped.
4. **Final reconciliation.** Comparison of what remains on the partition against List 2; every discrepancy is reported.

---

## 19. Key design decisions and resolutions between the two drafts

1. **Priority is rescuing private data, not maximizing deletions.** All ambiguous files go to List 1.
2. **The program never deletes.** `PLAN.md` described deletion as phase 5 of the same program; the safer rule of the second draft wins — deletion is moved to a separate future stage (§18) that keeps the good ideas of `PLAN.md` (dry run, hash verification, quarantine, reconciliation).
3. **Local AI by default.** `PLAN.md` assumed an API model; the second draft requires local processing. Local Qwen3 is the default because no file content leaves the machine and there is no token cost. An API backend stays available as an explicit option.
4. **Two-pass classification retained.** The cost-saving idea of `PLAN.md` (cheap pass first, strong model only for the uncertain band) is kept, with both passes running locally.
5. **NTFS signals and registry map retained.** `Zone.Identifier`, owner SID, entropy, quick hash, file ID and the registry application map from `PLAN.md` are added to the architecture of the second draft as dedicated modules; they are the cheapest and most reliable evidence on a Windows partition.
6. **System roots are not deleted by location alone.** `PLAN.md` sent everything under `Windows\` to DELETE regardless of the AI; the second draft requires recognising private files even inside system areas. Resolution: rule-based List 2 for system roots *only* when owner/registry/signature agree and no personal-type signal is present; otherwise REVIEW.
7. **`$Recycle.Bin` is surfaced, not deleted.** Resolution in favour of the second draft's principle: the bin is enumerated with original paths and left to the user.
8. **Lean interface first.** The React + FastAPI + Docker stack of the second draft is deferred; version 1.0 is a native Windows CLI with a static HTML report with thumbnails (`PLAN.md`), because the scanner must access the partition and the Intel GPU natively anyway.
9. **Hashing strategy.** xxHash64 for fast de-duplication during the scan (`PLAN.md`); SHA-256 as evidence for the final lists, optionally for all files (second draft).
10. **The 90 % threshold is a qualification threshold, not a guarantee.** Model confidence and rule satisfaction are shown separately in the reports.
11. **Unreadable never means worthless.** Every read failure goes to Register 3 / REVIEW.
12. **Test on a copy first.** The real partition is scanned only after the program has been validated on a copy or a representative data set, with zero valuable files on List 2.

**Recommended first milestone:** version 1.0 that only scans, analyses and produces the reports — valuable / to review, deletion candidates above 90 %, unscanned and errors — with no deletion functionality.
