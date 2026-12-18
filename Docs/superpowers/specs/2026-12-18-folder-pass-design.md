# Folder pass: let the model see folder structure

Date: 2026-12-18. Status: implemented.

## Goal

The project exists to rescue private files and unique information. Anything that can be
installed, downloaded or built again has no value to the owner. Today the model judges each
file with almost no view of its surroundings: `sibling_summaries` gives only extension counts
for the parent and grandparent folder ("54 .dll, 9 .pdb"). It cannot tell build output from
the source next to it, a game's `save/` from its data files, or keep one family of files
consistent (on the test folder, `Keywords/` was split 10 on List 1, 13 on List 2).

A folder pass asks the model once per folder what the folder is, and gives that answer to
every file in it.

## Decisions (agreed with the owner)

- The folder role is **context only**. Every file is still judged on its own.
- It is also a **safety brake**, never an accelerator: a folder judged `user_content`, or a
  file the folder pass names as unique, blocks a *model* DELETE (the file goes to REVIEW).
  Nothing ever moves to List 2 because of a folder role.
- Rule-based decisions (signed executables, archive copies, pool A, driver packages) are not
  affected by the brake.

## Step 0: deterministic before probabilistic

FINAL_PLAN §2 says the model only sees the ambiguous remainder. The code sends every non-PE,
non-manual-review file to the model before `decide`, including Windows, WinSxS, caches and
temp files, whose pool A decision ignores the model's answer.

- Before `classify`, build a `DecisionContext` (rules, installed-app locations from the
  `installation` phase, driver packages) and compute the files whose decision ignores the
  model: pool A files that are not in a driver package.
- `classify_records` skips those files. Pool B (reusable check), pool C, driver-package files
  and archive copies (a model KEEP matters there) still go to the model.
- No decision changes. Only the number of requests drops.

## Folder pass

Runs after step 0 and before pass 1, only with AI enabled in full mode.

**Which folders:** every folder that directly contains at least one file going to the model.
The scan root (`rel_path` "") counts as a folder.

**Input** (from the database only; nothing is read from the source again):

```json
{"path": "D:\\Gry\\Heroes3",
 "files": [{"name": "data.pak", "size": 123456, "modified": "2008-01-01"}, "..."],
 "more_files": 0,
 "extension_counts": {"pak": 12, "exe": 1},
 "subfolders": [{"name": "save", "files": 4, "top_extensions": ["sav", "txt"]}],
 "more_subfolders": 0}
```

- Up to 150 files (sorted by name) and 50 subfolders. Beyond that, `more_files` /
  `more_subfolders` carry the remainder; `extension_counts` always covers every file.
- No content samples: the file pass has them; this pass is about structure.

**Output** per folder:

```json
{"path": "D:\\Gry\\Heroes3", "role": "reproducible",
 "what": "installed game; save/ holds the player's saves",
 "unique": ["save"]}
```

- `role` is one of `user_content`, `reproducible`, `mixed`, `unknown`.
- `what` is a short description (trimmed to 200 characters).
- `unique` lists names of files or subfolders directly in this folder that hold unique user
  data (matched case-insensitively, a trailing `/` ignored). Non-string items are dropped.
- `path` must equal the folder path that was sent; otherwise the answer is invalid.

**Model and batching:** the pass-2 model (`--model-pass2`): a role affects every file in the
folder and there are far fewer folders than files. Five folders per request (fixed;
`--batch-size` applies to file batches only). Refused (400/
413/422) or timed-out requests are split the same way as file batches; a single folder that
is still refused gets no role.

**Cache and resume:** results go into the existing `ai_cache` table under the key
`folder:<sha1 of the input JSON>` with the model and prompt version. A folder whose listing
has not changed is not asked again on resume; a changed folder is. No new table.

**Errors:** an invalid answer or a refused single folder means no role for that folder (no
context, no brake); the scan goes on. An unreachable endpoint stops the scan as in the file
passes (database marked interrupted, same command resumes).

**Progress:** a new `folders` phase on the console and in the UI, counting folders done.

## File pass changes

- `_file_context` gains:
  - `folder_role`: `{role, what, named_unique}` for the file's folder, when it has a role.
    `named_unique` is true when the file's name is in that folder's `unique` list.
  - `ancestor_roles`: up to two nearest ancestor folders with a role, nearest first, each
    `{path, role, what}`.
  - The extension counts (`sibling_folder`, `parent_folder`) stay.
- The system prompt gains one sentence: folder_role describes the folder as a whole and
  ancestor_roles the folders above it; use them to tell unique user data from content that
  can be installed, downloaded or built again, but judge the file itself.
- `PROMPT_VERSION` goes from 1 to 2, so answers given without folder context are asked again
  when an older scan is resumed.
- The file's own folder role (`{role, what, named_unique}`) and its ancestor roles are stored in
  `evidence["folder_role"]` and `evidence["ancestor_roles"]`; the prompt and the engine read them from there.

## Brake

In `engine._apply_model`, for a model DELETE, add a blocker when
`evidence["folder_role"]` has `role == "user_content"` or `named_unique` is true. The existing
note then reads, for example:
`safety rules blocked List 2: folder holds user content (photos from a 2019 trip)`.

- No confidence threshold: the brake can only make a decision safer.
- Only model DELETEs; rule-based List 2 entries are untouched.

## Report

- Braked files carry the note in their reasons.
- `classification.md` reports how many folders were judged and how many have no role.
- Skipped: a separate `folders.md` listing every folder role. Add it if the owner wants to
  audit the folder judgements after the first real scan.

## Tests (fake client, no network)

1. A pool A file is not sent to the model; a pool C file is.
2. The folder input respects the caps (150 files, 50 subfolders, `more_*`, full extension
   counts).
3. The folder pass runs before pass 1, the role reaches the file prompt, and a resumed scan
   does not ask about an unchanged folder again.
4. Brake: a model DELETE 0.99 in a `user_content` folder ends REVIEW with the note; in a
   `reproducible` folder the decision is the same as before.
5. An invalid folder answer leaves the folder without a role and the scan finishes.

## Verification on real data

Through GNAI (pass 1 `deepseek-v4.1-flash-1017`, pass 2 `kimi-k3.1-pro`):

- `F:\Test_Folder`: compare List 1 before and after, the `Keywords/` consistency, and the
  number of model requests.
- A synthetic tree in a temp folder: a Visual Studio project (`Dll1.cpp`, `Dll1.vcxproj`,
  `Release/Dll1.dll` + `.pdb`), a game (`data.pak`, `save/slot1.sav`), a photo folder, and a
  Downloads folder with an installer.

## Docs

README (scan description) and FINAL_PLAN (§6.3 / §8 classification) describe the folder pass
and the step-0 filter.

## Out of scope

- Rules for known structures (project roots with `bin/obj/Release`, git clones with a
  remote). Add them when the folder pass shows where it is wrong on a real scan.
- Sending executables or manual-review formats to the model.
- Letting a folder role decide files without the file pass.
