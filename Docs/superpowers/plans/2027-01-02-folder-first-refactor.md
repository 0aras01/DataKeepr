# Folder-first Scan, DataKeepr.exe and Deletion: Implementation Plan

**Goal:** Judge folders with Jev first, label them TO DELETE or TO DELETE – REVIEW, read only the files that can still matter, and let the owner move the confirmed rest to the Recycle Bin. Ship it as a standalone `DataKeepr.exe`.

**Architecture:**
- The walk collects metadata only. Folder totals are computed from the database, Jev judges folders top-down, and the label lives in a new `folders` table.
- One routing function decides what happens to each file: inherit the folder label, go to the LLM, or wait for the owner. Headers and content are read only after the folder pass.
- Deletion is a separate job with its own plan, confirmation and log. The scan code never calls it.

**Tech Stack:** Python 3.12, sqlite3, vanilla JS, `typesafe-sdk`, `pywin32` (`IFileOperation`), PyInstaller, pytest, ruff.

**Status:** approved in outline by the owner on 2027-01-02. Nothing below is implemented.

---

## Owner decisions (2027-01-02)

1. `DataKeepr.exe` works without Python installed.
2. Deletion moves files to the Recycle Bin. There is no permanent delete in this plan: what the Bin cannot take stays on disk and is reported.
3. In a TO DELETE folder, code and documents may become TO DELETE when the LLM also says DELETE with confidence >= 0.90. Images stay REVIEW.

Choices made while writing the plan; the owner can overrule them:

- **The Python package stays `partition_auditor`.** Only the distribution, the command and the visible name change. Renaming the package touches about 50 source and test files and changes nothing for the user.
- **In a protected area the LLM still needs 0.95** (`protected_area_delete_confidence`), as today. Decision 3 does not lower it.
- **A subfolder of a TO DELETE folder is asked about separately** when it holds documents, multimedia, design, keys, financial, mail, database or archive files. Source code and `.txt` alone do not trigger a question, because nearly every program folder has them. Those files still go to the LLM one by one.
- **Deletion exists only on the page**, not on the command line.

## Facts in the code this plan depends on

| Fact | Where | Task |
|---|---|---|
| `never_delete_extensions` and `never_delete_dirs_globs` are in the YAML but no code reads them | `engine.load_rules` | 0.2 |
| `--jev-model` given to `ui` is ignored | `scan_session.parse_scan_settings` | 0.3 |
| Jev returns `confidence` and `probabilities`; the adapter drops both | `jev.JevFolderClient._ask` | 0.5 |
| Only folders that directly hold a file for the LLM are judged | `folders.run_folder_pass` | 2.3 |
| `.dll` and `.exe` headers are not read; the type is guessed from the extension | `walk_policy`, `scanner._magic_from_ext` | 3.1, 3.4 |
| Plain text named `.exe` is not a mismatch ("unknown content is not a mismatch") | `detector.detect_type` | 3.2 |
| `rules/` is found relative to the repository | `classifier`, `detector`, `engine` (`parents[2]`) | 1.1 |
| The specification says the program never deletes | `Docs/FINAL_PLAN.md` §1.3, §2.3, §17, §18 | 5.1 |
| The specification says AI is local unless a cloud API is enabled explicitly | `Docs/FINAL_PLAN.md` §2.13 | 2.4 |

## Conventions for every task

- One branch and one PR per stage, from `master`. Stages are done in order; tasks within a stage too.
- Write the failing test first, see it fail, implement, run the whole suite, commit.
- Tests: `.venv/Scripts/python.exe -m pytest -q`. Lint: `.venv/Scripts/python.exe -m ruff check .`. Not `uv run pytest`: it does not put the repository root on `sys.path`.
- Commit messages: an imperative subject and a body that says why. Nothing about AI, no `Co-Authored-By`. Push only when the owner asks.
- `list2_blockers` is never weakened, with one exception: the narrow rule of Task 3.5, which is owner decision 3.
- No test calls the real Jev API or a real LLM. No test deletes anything outside `tmp_path`.
- A new scan setting goes through every surface: `ClassifierConfig`, rules YAML, CLI, `ScanSettings`, `index.html`, the binding points in `app.js`, README.

## Labels and thresholds

| Folder answer | `label` | Shown as |
|---|---|---|
| `reproducible`, confidence >= 0.90 | `delete` | TO DELETE (red) |
| `reproducible`, 0.70 <= confidence < 0.90 | `delete_review` | TO DELETE – REVIEW (amber) |
| anything else, no answer, or no confidence | `NULL` | no label |

New keys in `rules/decision_rules.yaml`: `folder_delete_confidence: 0.90`, `folder_review_confidence: 0.70`, `folder_ask_groups: [documents, multimedia, design, keys, financial, mail, databases, archives]`.

## File routing

The first matching row wins.

| # | File | Result |
|---|---|---|
| 1 | Scan error, reparse point, Recycle Bin content | Register 3, as today |
| 2 | `never_delete_*`, manual-review formats (`.doc`, `.7z`, ...) | as today, never a delete label |
| 3 | Content disagrees with the extension | LLM; at most REVIEW |
| 4 | Decided by an existing rule (system file, cache, driver package, build output, fact) | as today |
| 5 | In a labelled folder: a PE extension and a verified PE header | inherits the folder label |
| 6 | In a labelled folder: documents, code, text | LLM. DELETE >= 0.90 (>= 0.95 in a protected area) takes the folder label; otherwise KEEP or REVIEW |
| 7 | In a labelled folder: images, audio, video, design, archives | REVIEW, not sent to the LLM |
| 8 | In a labelled folder: any other type | TO DELETE – REVIEW |
| 9 | No label: personal or text type | as today (KEEP in a protected area, otherwise LLM) |
| 10 | No label: signed program | as today (List 2 candidate) |
| 11 | No label: everything else | REVIEW, not sent to the LLM |

---

# Stage 0: Groundwork

Branch `jev-groundwork`.

### Task 0.1: Commit the current Jev work

**Files:** the 11 modified files, `src/partition_auditor/jev.py`, `tests/test_jev.py`, this plan.

- [ ] Leave out `DataKeepr_review.ps1`, `pozostałe_do_cr.txt` and `tmp_cr_reviews/`: they are the owner's local files.
- [ ] `pyproject.toml` lists `src/jev_tests` as a workspace member, but that folder is untracked, so a fresh clone could not run `uv sync`. Move `typesafe-sdk` from the `jev` extra to `dependencies`, remove `[tool.uv.workspace]`, run `uv lock`. Leave the `src/jev_tests` folder on disk.
- [ ] Replace "uv sync --extra jev" in `jev.py`, `cli.py`, `index.html`, the rules file and the README.
- [ ] Check: `git clone` into the scratch directory, `uv sync --extra dev`, full suite green there.
- [ ] Commit: `Label folders with the TypeSafe Jev model`.

### Task 0.2: Enforce the never-delete lists

**Files:** `engine.py` (`RuleSet`, `load_rules`, `list2_blockers`), `tests/test_engine.py`.

- [ ] Failing tests:

```python
def test_never_delete_folder_blocks_even_a_confident_model():
    rec = _ai_delete("Users/Jan/AppData/Roaming/Signal/cache.bin", confidence=0.99)  # local helper
    rec.evidence["folder_role"] = {"role": "reproducible", "what": "", "named_unique": False}
    decide_all([rec], DecisionContext(rules=load_rules()))
    assert rec.list_ == "1"
    assert "never-delete folder" in rec.evidence["safety_blockers"]


def test_every_never_delete_extension_is_loaded():
    rules = load_rules()
    assert {"kdbx", "pst", "doc", "7z"} <= rules.never_delete_exts
```

- [ ] Add `never_delete_exts: frozenset[str]` and `never_delete_dirs: tuple[str, ...]` to `RuleSet`. Match folders with `_under_glob`.
- [ ] `list2_blockers` adds `never-delete type` and `never-delete folder`. An `exact_duplicate` stays exempt from the type rule (owner decision 2026-12-20) but not from the folder rule.
- [ ] Record the blockers also when `_apply_model` stops a DELETE before List 2, so the test can read them.
- [ ] Commit: `Enforce the never-delete lists from the rules file`.

### Task 0.3: Jev settings work from the page

**Files:** `scan_session.py`, `ui.py` (`_models`), `cli.py`, `controller.py`, `web/index.html`, `web/app.js`, `tests/test_jev.py`, `tests/test_scan_form.py`.

- [ ] Failing tests: `parse_scan_settings({"source": "D:\\", "jev_model": "jev-2"}, ...)` gives `settings.jev_model == "jev-2"` and it reaches `ClassifierConfig.model_jev`; the key never appears in `settings.public()`; `POST /api/models/check` with `folder_provider: "jev"` runs `check_jev` and reports its error.
- [ ] Add the fields "Jev model" and "Jev API key". The key works like the existing API key: kept in memory, never sent back to the page or stored in the browser. An empty field means `TYPESAFE_API_KEY`.
- [ ] `ClassifierConfig` gains `jev_api_key: str | None`, with `repr=False`; `run_scan` passes it to `JevFolderClient(api_key=...)`.
- [ ] Commit: `Take the Jev model and key from the scan page`.

### Task 0.4: Folder totals

**Files:** create `src/partition_auditor/folder_tree.py`, `tests/test_folder_tree.py`.

- [ ] Interface:

```python
@dataclass
class FolderNode:
    rel_path: str                    # "" is the scan root
    path: str
    parent: str | None
    depth: int
    own_files: list[FileRecord]      # directly inside
    children: list[str]              # rel paths
    files_total: int = 0             # with subfolders, as are all fields below
    size_total: int = 0
    oldest: float | None = None
    newest: float | None = None
    by_ext: dict[str, tuple[int, int]] = field(default_factory=dict)  # ext -> (files, bytes)


def build_tree(records: Iterable[FileRecord]) -> dict[str, FolderNode]: ...
def jev_state(node: FolderNode, tree: dict[str, FolderNode], *, max_names: int = 150) -> dict: ...
```

- [ ] `jev_state` returns `path`, `size_total`, `files_total`, `oldest`, `newest`, `extensions` (a list of `{ext, files, bytes}`, most files first, then by name), `files` (name, size, date), `more_files`, `subfolders` (name, files, bytes, top extensions), `more_subfolders`.
- [ ] Tests: totals include nested folders; a reparse point adds nothing; an empty folder has zeros; the output is the same for any record order (it is a cache key); 100,000 synthetic records are handled without recursion.
- [ ] Commit: `Compute folder totals from the inventory`.

### Task 0.5: Keep Jev's confidence

**Files:** `jev.py`, `folders.py`, `tests/test_jev.py`.

- [ ] Failing test: a fake answer with `confidence=0.93` and `probabilities={...}` comes back from `run_folder_pass` and from the cache with both values. A missing, non-numeric or out-of-range confidence becomes `None`.
- [ ] `JevFolderClient` adds `confidence` and `probabilities` to each result; `validate_folder_answer` keeps them.
- [ ] Change `_CACHE_PREFIX` to `"folder2:"`. Old entries have no confidence and would never get a label. Do not raise `PROMPT_VERSION`: it would also throw away every cached file answer.
- [ ] Commit: `Keep the confidence of Jev's folder answers`.

### Task 0.6: Calibrate Jev on real folders

**Files:** create `tools/jev_calibrate.py`, `tests/test_jev_calibrate.py`.

- [ ] `count --out AUDIT`: how many folders the scan would ask about, for `folder_ask_groups` as planned and with code and text added. Sends nothing.
- [ ] `sample --out AUDIT --to labels.csv -n 100`: a CSV of folders spread over top-level folders and sizes, with an empty `owner` column (`private`, `reproducible`, `mixed`).
- [ ] `score --out AUDIT --labels labels.csv`: asks Jev and prints a table of owner label against Jev label per confidence band, the median and slowest request, and the token usage.
- [ ] **Owner step:** fill in the CSV. `score` sends folder paths and file names to TypeSafe.
- [ ] **Gate for Stage 2:** no folder the owner marked `private` or `mixed` gets `reproducible` >= 0.90. If one does, change the prompt or raise `folder_delete_confidence`, then score again. Write the result into this file.
- [ ] Commit: `Add a calibration tool for folder labels`.

---

# Stage 1: DataKeepr.exe

Branch `datakeepr-exe`.

### Task 1.1: One place that finds the rules

**Files:** create `src/partition_auditor/paths.py`, `tests/test_paths.py`; modify `classifier.py`, `detector.py`, `engine.py`.

- [ ] `rules_dir()` returns the first that exists: `rules\` next to the exe (so the owner can edit it), the bundled copy (`sys._MEIPASS`), the repository's `rules/`.
- [ ] Test all three with `monkeypatch` on `sys.frozen`, `sys.executable` and `sys._MEIPASS`. Assert that `parents[2]` is left only in `paths.py`.
- [ ] Commit: `Find the rules folder in one place`.

### Task 1.2: The new name

**Files:** `pyproject.toml`, `cli.py`, `web/index.html`, `README.md`, tests that assert the old name.

- [ ] `[project] name = "datakeepr"`; scripts `DataKeepr` and, for existing shortcuts, `partition-auditor`, both to `partition_auditor.cli:main`.
- [ ] `prog="DataKeepr"`, help examples and page text. Model prompts keep their wording, because changing it changes the answers.
- [ ] Unchanged on purpose: `PARTITION_AUDITOR_API_KEY`, the browser storage key `partition-auditor-ui`, the database file name. Existing settings and audits keep working.
- [ ] Commit: `Rename the program to DataKeepr`.

### Task 1.3: A double-click opens the page

**Files:** `cli.py`, `tests/test_scan_form.py`.

- [ ] Failing test: `main([])` calls `serve_ui` with `%LOCALAPPDATA%\DataKeepr\audit` as the output folder; `main(["help"])` still prints help.
- [ ] The form shows that folder. A scan whose source contains it is refused by `assert_output_outside_source`, as today.
- [ ] Commit: `Open the page when DataKeepr starts without arguments`.

### Task 1.4: Build the exe

**Files:** create `packaging/DataKeepr.spec`, `packaging/build.py`; modify `pyproject.toml` (extra `build = ["pyinstaller>=6"]`), `README.md`.

- [ ] One-folder build with a console window: it starts faster than one-file, and the console shows the address and the progress. Bundle `web/`, `rules/`, `typesafe_sdk` with its data, and `win32com.shell`. Put an editable `rules\` next to the exe.
- [ ] `build.py` builds, copies `dist/DataKeepr` to the scratch directory and, with `PATH` reduced to `System32`, runs there:
  1. `DataKeepr.exe help`;
  2. `DataKeepr.exe scan <fixture> --out <dir> --no-ai`, then compares the lists with the same scan run from source;
  3. `DataKeepr.exe ui`, then requests `/` and `/api/scan`;
  4. a Jev check without a key, which must name `TYPESAFE_API_KEY` and not an import error.
- [ ] **Owner step:** start it once on a PC without Python. The exe is not signed, so SmartScreen may warn.
- [ ] Commit: `Build a standalone DataKeepr.exe`.

---

# Stage 2: Folder labels

Branch `folder-labels`. Starts after the gate of Task 0.6.

### Task 2.1: The folders table

**Files:** `db.py`, `tests/test_db.py`.

- [ ] Schema, created with `IF NOT EXISTS` so older audits open unchanged:

```sql
CREATE TABLE IF NOT EXISTS folders (
    rel_path TEXT PRIMARY KEY,
    path TEXT NOT NULL,
    parent TEXT,
    files_total INTEGER NOT NULL,
    size_total INTEGER NOT NULL,
    by_ext TEXT NOT NULL,
    role TEXT,
    confidence REAL,
    probabilities TEXT,
    label TEXT CHECK (label IN ('delete', 'delete_review')),
    source TEXT NOT NULL CHECK (source IN ('model', 'inherited', 'none')),
    model TEXT
);
```

- [ ] `replace_folders(rows)` in one transaction, and `folder_labels() -> dict[str, dict]`.
- [ ] Test: a database made before this change opens and returns no labels.
- [ ] Commit: `Store folder totals and labels`.

### Task 2.2: From answer to label

**Files:** `folders.py` (`label_for`), `engine.py` (`RuleSet`), `rules/decision_rules.yaml`, `tests/test_folders.py`.

- [ ] Failing test:

```python
@pytest.mark.parametrize(
    ("role", "confidence", "label"),
    [
        ("reproducible", 0.90, "delete"),
        ("reproducible", 0.8999, "delete_review"),
        ("reproducible", 0.70, "delete_review"),
        ("reproducible", 0.6999, None),
        ("reproducible", None, None),
        ("user_content", 0.99, None),
        ("mixed", 0.99, None),
        ("unknown", 0.99, None),
    ],
)
def test_folder_label_follows_role_and_confidence(role, confidence, label):
    assert label_for(role, confidence, load_rules()) == label
```

- [ ] The scan root, a folder under `never_delete_dirs_globs`, `.git` and a parent of either of the last two never get a label, whatever Jev says.
- [ ] `load_rules` rejects thresholds outside `0 < review < delete <= 1`.
- [ ] Commit: `Turn confident folder answers into labels`.

### Task 2.3: Ask top-down

**Files:** `folders.py` (`run_folder_pass`), `controller.py`, `tests/test_folders.py`, `tests/test_jev.py`.

- [ ] Failing tests with a fake Jev that records its calls:
  - a folder with only `.dll` files is asked about;
  - below a `delete` folder, a subfolder with only `.dll` and `.txt` is not asked and inherits;
  - below a `delete` folder, a subfolder with a `.docx` anywhere inside is asked, and `user_content` leaves it unlabelled;
  - a subfolder in a protected area is always asked;
  - below a `delete_review` or unlabelled folder every subfolder is asked;
  - a second run asks nothing (cache);
  - a stop in the middle resumes without asking the same folder twice.
- [ ] Go level by level, using `_in_order` for parallel requests within a level. Only the scan thread writes the database.
- [ ] Do not ask about: the scan root, `$Recycle.Bin`, `System Volume Information`, empty folders, and the inside of `node_modules`, `WinSxS` and the other `meta_only_dir_names`. Those take the parent's label.
- [ ] A refused request (400, 422) is repeated once with `max_names=40`. Refused again: no label.
- [ ] `attach_roles` keeps feeding `folder_role` to the file prompts.
- [ ] Commit: `Judge every folder from the top down`.

### Task 2.4: Jev by default

**Files:** `classifier.py`, `scan_session.py`, `rules/decision_rules.yaml`, `web/index.html`, `web/app.js`, `README.md`, `Docs/FINAL_PLAN.md` §2.13.

- [ ] `folder_provider` defaults to `jev` in all four places. `chat` stays available; it gives roles for context but no confidence, so no labels.
- [ ] Without a key the scan stops before it reads the disk. The message names `TYPESAFE_API_KEY`, `--folder-provider chat` and `--no-ai`.
- [ ] The page says before the first Jev scan: "Folder paths, file names, sizes and dates are sent to TypeSafe. File contents are not." Start stays disabled until it is accepted; the browser remembers it. The command line prints the same line to stderr.
- [ ] §2.13 records the owner decision: folder metadata may go to the cloud, file content may not.
- [ ] Update tests that rely on the `chat` default.
- [ ] Commit: `Label folders with Jev by default`.

---

# Stage 3: The file pass

Branch `file-routing`.

### Task 3.1: A real PE check

**Files:** `detector.py`, `tests/test_detector.py`.

- [ ] `pe_kind(header: bytes) -> Literal["dll", "program"] | None`: `MZ`, then `PE\0\0` at the offset stored at 0x3C, then the DLL flag `0x2000` in the file characteristics.
- [ ] Tests: a minimal DLL, a minimal EXE, `MZ` followed by text, an offset beyond the header, a truncated file, a 16-bit `NE` file. The last four return `None`.
- [ ] A `.dll` whose header is not a DLL is a mismatch. `.ocx`, `.cpl`, `.ax` and `.mui` count as DLLs; `.exe` and `.scr` need `program`.
- [ ] Commit: `Check PE files by their real header`.

### Task 3.2: Text that pretends to be a program

**Files:** `detector.py`, `content.py` (`_should_extract`), `classifier.py` (`wants_model`), `tests/test_detector.py`, `tests/test_content.py`, `tests/test_classifier.py`.

- [ ] Failing tests: `detect_type(b"Haslo do banku: ...", "exe") == ("text", True)`; the same for UTF-8 with Polish letters, CP1250 and UTF-16 with a BOM. Random bytes named `.exe` give `(None, True)`. `notes.txt` with text stays `(None, False)`.
- [ ] The rule applies only to extensions with a known binary format. An unknown extension with unknown content is still not a mismatch.
- [ ] A mismatched `.exe`, `.dll` or `.sys` is extracted as text and sent to the LLM.
- [ ] Test that an LLM DELETE for it ends as REVIEW: `extension/content mismatch` already blocks List 2.
- [ ] Commit: `Send text hidden behind a program extension to the model`.

### Task 3.3: The routing function

**Files:** create `src/partition_auditor/routing.py`, `tests/test_routing.py`.

- [ ] Interface:

```python
class Route(StrEnum):
    AS_TODAY = "as_today"            # rows 1, 2, 4, 9, 10
    INHERIT = "inherit"              # row 5
    MODEL = "model"                  # rows 3, 6
    REVIEW = "review"                # rows 7, 11
    DELETE_REVIEW = "delete_review"  # row 8


def route(rec: FileRecord, label: str | None, context: DecisionContext) -> Route: ...
```

- [ ] One parametrised test per row of "File routing", and one for each pair where the order matters: mismatch before inherit, never-delete before the label, build output before the label.
- [ ] Property test: for every extension in `file_types.yaml` and every label, a file with `ext_mismatch` or a never-delete type never gets `INHERIT` or `DELETE_REVIEW`.
- [ ] Commit: `Decide in one place where a file goes`.

### Task 3.4: The new order of phases

**Files:** `controller.py`, `scanner.py`, `content.py`, `web/app.js` (`phaseNames`), `tests/test_scan_control.py`, `tests/test_scan_perf.py`, `tests/test_scanner.py`.

Order: `counting`, `inventory` (metadata), `installation`, `folders`, `signals` (headers), `content`, `manual_review`, `classification`, `decisions`, `reports`.

- [ ] Failing test: an opener that records every read shows that nothing is opened before the folder pass except registry hives and browser history.
- [ ] `signals` reuses `_resolve_parallel_signals`. It reads 4 KB from files that take the folder label and the full quick hash from the rest. In labelled folders it also reads headers that `walk_policy` defers today.
- [ ] `content` extracts only the files routed to `AS_TODAY` or `MODEL`.
- [ ] Resume: store `evidence["signals"]` as `header` or `full`. `_resume_skip` uses it instead of "no quick hash means unread", so files read by header only are not read again.
- [ ] `--fast` and `--no-ai` have no folder pass and give the same lists as before. Test against stored results of the current version.
- [ ] `tests/fs_snapshot.py`: the source is unchanged after a full scan.
- [ ] Commit: `Judge folders before reading files`.

### Task 3.5: Labels in the decision engine

**Files:** `engine.py`, `tests/test_engine.py`, `tests/test_owner_decisions.py`, `Docs/FINAL_PLAN.md` §9.

- [ ] Failing tests:

| Case | Expected |
|---|---|
| verified `abcd.dll`, label `delete` | List 2, DELETE, `evidence["label"] == "delete"` |
| the same, unsigned, in `AppData` | the same |
| the same, older than 15 years | the same; the age rule is for LLM answers |
| `abcd.dll` with text inside | REVIEW |
| verified DLL, label `delete_review` | List 1, REVIEW, `evidence["label"] == "delete_review"` |
| `readme.txt`, LLM DELETE 0.90, label `delete` | List 2 |
| `readme.txt`, LLM DELETE 0.90, label `delete`, in `Users` | REVIEW; needs 0.95 |
| `umowa.docx`, LLM KEEP, label `delete` | KEEP |
| `Program.cs`, LLM DELETE 0.95, no label | REVIEW, as today |
| `photo.jpg`, `baza.sqlite`, `klucz.pem`, label `delete` | REVIEW |
| `data.xyz`, label `delete` | REVIEW, `evidence["label"] == "delete_review"` |

- [ ] The DLL rule is `evidence["rule"] = "folder_label"`. It counts as the second proof in a protected area.
- [ ] The one exception in `list2_blockers`: `personal-type file` does not apply when all of these hold: folder label `delete`, type group `documents` or `code`, valid LLM DELETE at the required confidence, no uncertainties, no personal signal, not a never-delete type.
- [ ] Clear `evidence["label"]` at the start of `_decide_one`, like `near_threshold`.
- [ ] Commit: `Let files follow the label of their folder`.

### Task 3.6: Compare with the old scan

- [ ] Scan the same real folder twice with fresh output folders: `master` before Stage 2, and this branch.
- [ ] `tools/compare_audits.py OLD NEW` lists files per old and new verdict, LLM requests, and time per phase.
- [ ] **Owner step:** review every file that is new on List 2, or a random 200 if there are more.
- [ ] **Gate for Stage 5:** no valuable file on List 2 (`FINAL_PLAN.md` §13). Write the numbers into this file.
- [ ] Commit: `Add a comparison of two audits`.

---

# Stage 4: The page and the reports

Branch `label-ui`.

### Task 4.1: Labels in the API

**Files:** `ui.py` (`query_folders`, `_filters`, `_fill_page`, `_file_row`), `tests/test_folder_view.py`, `tests/test_list_controls.py`.

- [ ] `/api/folders` rows gain `label`, `confidence`, `source`, `role` and `to_keep`: the number of files below with KEEP, REVIEW without a delete label, Register 3, or an owner keep mark.
- [ ] `/api/files` gains `label=delete|delete_review|none` and `label_counts`, counted before the label filter like the other chips.
- [ ] Test: an audit without labels answers with `null` and still works.
- [ ] Commit: `Serve folder labels to the page`.

### Task 4.2: Labels on the page

**Files:** `web/index.html`, `web/app.js`, `web/app.css`, `tests/test_web_shell.py`.

- [ ] Folder rows: a red TO DELETE or amber TO DELETE – REVIEW badge with the confidence in percent, and "3 files to keep" when `to_keep > 0`. Inherited labels say "from the parent folder". The text is always shown: colour is never the only signal.
- [ ] File rows: the same badges, and filter chips with counts and sizes. File details show role, confidence and all four probabilities.
- [ ] The Help tab explains both labels in two sentences.
- [ ] Check in a browser in both themes: badge contrast at least 4.5:1, keyboard use, a folder name of 200 characters.
- [ ] Commit: `Show folder labels in colour`.

### Task 4.3: Labels in the reports

**Files:** `report.py`, `inventory.py`, `tests/test_reports_rebuild.py`.

- [ ] New `folder_labels.md` (path, label, confidence, files, size, files to keep), a `label` column in `files.csv`, and totals in `summary.json` and `report.html`.
- [ ] `report --out` rebuilds them from the database.
- [ ] Commit: `Report the folder labels`.

---

# Stage 5: Deletion

Branch `recycle`. Starts after the gate of Task 3.6.

### Task 5.1: Change the specification first

**Files:** `Docs/FINAL_PLAN.md` §1.3, §2.1, §2.3, §17, §18, `IDEA.md`, `README.md`, `cli.py` description.

- [ ] New rule: the scan never writes to the source. The only write is a move to the Recycle Bin that the owner started and confirmed for a plan they saw.
- [ ] Commit: `Specify deletion to the Recycle Bin`.

### Task 5.2: Find out what the Recycle Bin does

**Files:** create `tools/recycle_probe.py`.

- [ ] Use `IFileOperation` with an `IFileOperationProgressSink` (pywin32 ships a demo). `PreDeleteItem` gets `TSF_DELETE_RECYCLE_IF_POSSIBLE` when Windows intends to recycle; without that flag the sink must abort the operation.
- [ ] Record the flag, the result and whether the file is still there, for throwaway files in these cases: fixed disk, USB drive, Bin switched off for the volume, file larger than the Bin's limit, path over 260 characters, read-only file, file in use, folder with files.
- [ ] `FOFX_RECYCLEONDELETE` is missing from `shellcon`; define it as `0x00080000`.
- [ ] **Gate:** nothing is ever deleted permanently in any case. If one case does it, Task 5.5 refuses that case before calling Windows. Write the results into this file.

### Task 5.3: The deletion plan

**Files:** create `src/partition_auditor/deletion.py`, `tests/test_deletion.py`; modify `controller.py` (store the volume serial as meta `source_volume`), `db.py`.

- [ ] Interface:

```python
@dataclass(frozen=True)
class PlannedItem:
    path: str
    rel_path: str
    is_dir: bool
    files: int
    size: int


@dataclass(frozen=True)
class DeletionPlan:
    token: str                          # hash of the audit and of every planned path, size and mtime
    items: list[PlannedItem]
    refused: list[tuple[str, str]]      # path, reason
    files: int
    size: int


def plan_deletion(out: Path, *, folders: list[str], files: list[str]) -> DeletionPlan: ...
```

- [ ] A file is allowed when it is on List 2 without a keep mark, or when the owner marked it not needed and the mark is not stale. TO DELETE – REVIEW needs the mark.
- [ ] A folder becomes one item only when every file below it is allowed. Otherwise its allowed files are planned one by one.
- [ ] Refuse: Register 3, reparse points and anything below them, the scan root, paths outside the source, and `%SystemRoot%`, `%ProgramFiles%`, `%ProgramFiles(x86)%` and `%ProgramData%` of the running Windows.
- [ ] An interrupted or `--fast` scan cannot be used for deletion. Audits made before this change have no volume serial and need a new scan.
- [ ] One test per rule.
- [ ] Commit: `Plan what may be deleted`.

### Task 5.4: Check again right before deleting

**Files:** `deletion.py`, `tests/test_deletion.py`.

- [ ] For each file: the same volume serial, size, modification time and file ID as in the audit, and not a reparse point. Any difference: skip it and say why.
- [ ] For a whole folder: list it again. One new, missing or changed file: fall back to single files, and the new file stays.
- [ ] **The copy that stays must still be there.** A file that is on List 2 because of `exact_duplicate`, `system_duplicate` or `archive_copy` is deleted only if the kept copy or the archive exists, is unchanged and is not in the same plan. For `exact_duplicate` also compare SHA-256 of both files now.
- [ ] Tests: each difference; the kept copy deleted by an earlier job; the original and its copy selected together (one must remain); a file added to the folder after the preview.
- [ ] Commit: `Verify every file again before it is deleted`.

### Task 5.5: The Recycle Bin

**Files:** create `src/partition_auditor/recycle_bin.py`, `tests/test_recycle_bin.py`.

- [ ] `class Recycler(Protocol): def recycle(self, path: str) -> RecycleResult`, with `WindowsRecycler` and a fake for tests. `RecycleResult.status` is `recycled`, `refused` or `failed`.
- [ ] `PreDeleteItem` without the recycle flag aborts with `refused`. If `PostDeleteItem` reports success but no item in the Bin, the whole job stops with an error.
- [ ] No dialogs, no elevation, no change of owner or permissions. COM is initialised in the worker thread.
- [ ] One real test, run only with `DATAKEEPR_TEST_RECYCLE=1`: recycle a file from `tmp_path`, find it in the Bin, restore it, compare the bytes.
- [ ] Test that no other module in `src/` calls `os.remove`, `unlink` or `rmtree` on a source path: an allow-list of the five existing calls in `benchmark`, `copy_keep`, `export` and `export_7z`.
- [ ] Commit: `Move files to the Recycle Bin`.

### Task 5.6: The deletion job and its log

**Files:** `deletion.py` (`DeletionJob`, shaped like `export.ExportJob`), `db.py`, `ui.py`, `controller.py` (`_resume_skip`), `tests/test_deletion.py`, `tests/test_scan_ui.py`.

- [ ] Table `deletions` (job, path, rel_path, size, mtime, sha256, rule, label, confidence, status, error, started_at, finished_at) and `logs/deletion.csv`. Write the row as `started` before the call and finish it after, so a crash leaves a trace.
- [ ] Endpoints: `POST /api/delete/plan`, `POST /api/delete/start {"token"}`, `POST /api/delete/stop`, `GET /api/delete/status`. Start builds the plan again; another token gives 409 and a new preview.
- [ ] Share `job_lock`: a scan, an export and a deletion never run together.
- [ ] Recycled files disappear from the lists, counts and export. A file restored from the Bin is scanned again on the next run.
- [ ] Tests: stop after the current item; a foreign `Origin` gets 403 on each POST; an old token; one failed file does not stop the others.
- [ ] Commit: `Run and log a deletion`.

### Task 5.7: Deletion on the page

**Files:** `web/index.html`, `web/app.js`, `web/app.css`, `README.md`.

- [ ] "Move to Recycle Bin…" for the selected files and on folder rows. It opens the preview: number of files, size, folders, largest items, and every refused item with its reason.
- [ ] The confirm button names the action and the amount: "Move 1,204 files (3.1 GB) to the Recycle Bin". Cancel has the focus, and Enter does not confirm.
- [ ] The preview says that space is freed only after the Bin is emptied, and suggests exporting the files to keep first when no export was made from this audit.
- [ ] During the job: progress and Stop. After it: moved, skipped and failed, with reasons and the path of the log.
- [ ] Commit: `Delete from the page`.

### Task 5.8: Acceptance on a copy

- [ ] Copy a real folder of a few thousand files to a test folder. Scan it, label it, delete one TO DELETE folder and a selection of files.
- [ ] Compare the disk with the log: everything logged as recycled is gone and in the Bin, everything else is unchanged (SHA-256 before and after).
- [ ] Restore the folder from the Bin and compare again.
- [ ] Repeat with the built `DataKeepr.exe`.
- [ ] Only then use it on the old partition.

---

## Where each requirement is covered

| Requirement | Tasks |
|---|---|
| `DataKeepr.exe`, works without Python | 1.1–1.4 |
| Delete from the application, to the Recycle Bin | 5.1–5.8 |
| Folders first: path, size, file counts by extension, the owner's prompt | 0.4, 2.3, 3.4 |
| `reproducible` >= 0.90 and 0.70–0.90 | 0.5, 0.6, 2.2 |
| Red TO DELETE label | 4.1, 4.2 |
| A real DLL in a TO DELETE folder is TO DELETE | 3.1, 3.5 |
| Only private types and mismatches go to the LLM | 3.2, 3.3 |
| Code and documents may be TO DELETE, images not | 3.5 |

## Not in this plan

Permanent deletion, emptying the Bin, deletion from the command line, code signing, an installer, renaming the Python package.
