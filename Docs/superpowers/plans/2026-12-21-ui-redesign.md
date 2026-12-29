# Web UI redesign implementation plan

> Spec: `Docs/superpowers/specs/2026-12-20-ui-redesign-design.md`. Branch `ui-redesign`.

**Goal:** the sidebar layout with separate Files and Export pages, a details side panel, a pinned action bar, keyboard selection, items per page, an extension list, hide reviewed with restore, resizable columns.

**Architecture:** the page is `src/partition_auditor/web/{index.html,app.css,app.js}`, joined by `ui.py` into one document (`_PAGE`). No framework, no build, no remote assets. Server data goes into the DOM with `textContent` only; `innerHTML` only clears.

**Rules for every task:** LF line endings (never `Path.write_text`); no AI wording or trailer in commits; run `ruff check src tests` and `pytest` before each commit; keep every existing id unless a task renames it, and then update the tests that pin it in the same commit.

## Done

- Stage 1 (`53b2615`): page moved into `web/`.
- Stage 2 (`677f7aa`): sidebar shell, dense style, light/dark/system theme, collapsible sidebar (`tests/test_web_shell.py`).

## Task A (server, independent, Python only: `ui.py` `query_files`, tests)

Contract the page relies on:

- `limit` on `/api/files` is capped at 500 (a larger or non-numeric value falls back to the cap or the old default; it never errors).
- The `/api/files` answer gets `"extensions": [{"ext": "pdf", "count": 98}, ...]`: the files that match every filter **except** `ext`, grouped by lower-case extension without the dot, sorted by count descending then name, at most 200 entries. Files without an extension are skipped.
- Tests in `tests/test_list_sizes.py` or a new `tests/test_files_extensions.py`, using the existing fixtures that build a small audit database.

## Task B (page: Files and Export pages, details panel, action bar)

1. Split `panel-review` into `panel-files` and `panel-export` (and `tab-review` into `tab-files` and `tab-export`) in `index.html` and `showTab`; sidebar entries Files and Export; Help stays. `goto-review` opens Files. The Files page keeps the filters, counts, folder card and table; the export card moves to `panel-export` unchanged. Update every test that pins `panel-review` or `tab-review`.
2. Details: replace the `details` dialog by a right side panel (`<aside id="details">` with the same inner ids), opened by a click on a row or Enter, collapsible with a button, state in `partition-auditor-ui` (`detailsMin`, validated boolean). `browse` and `lightbox` stay dialogs.
3. Pinned action bar at the bottom of the Files page: "N selected", Mark keep, Mark not needed, Clear mark, and "Export selected" (opens Export with `export-select` set to `paths`). Existing ids `mark-keep`, `mark-discard`, `mark-clear`, `count` are kept inside it.
4. Table: 28 px rows, status badges as today, sticky header.

## Task C (selection and keys; after B, same files)

- The active row (the one shown in the details panel) is separate from the selection. A plain click or Up/Down moves the active row only and does not change the selection; the active row has a visible frame.
- Selecting: checkbox, Ctrl+click, Space, Shift+click for a range from the anchor, Shift+Up/Down to extend, Ctrl+A for the rows on the page, a header checkbox for the page, and a link "Select all M filtered" in the bar when the whole page is selected.
- `k`, `n`, `u` mark the selection, or the active row when nothing is selected; the list reloads after the save. Keep `j`, Enter and the other keys the Help text lists, and update that text.
- Tests: `tests/test_owner_page.py` style (the script is run with node when it is available) for the selection logic kept in pure functions.

## Task D (after A and C)

- "Items on page": `PAGE` becomes a variable from the select `page-size` (25, 50, 80, 200, 500; default 80), stored in `partition-auditor-ui` (`pageSize`, validated against the list); a change returns to page 1.
- Extension filter `ext` becomes a select filled from `extensions` of the last answer (kept option `Any`); the selected value survives a reload even when it is not in the list.
- Hide reviewed: a toggle chip, on by default, sends `owner=none` when no Owner filter is chosen; "Show N hidden" (N from the owner counts: marked keep plus not needed in the current list) turns it off; a marked row shows a "Restore" button that posts `decision: null` to `/api/decide`.
- Resizable columns: a grip on each header cell, minimum 40 px, double click resets, widths in `partition-auditor-ui` (`columns`, array of numbers, validated), table `table-layout: fixed`.

## Task E (docs, last)

Update the Help panel and `README.md` for the new pages, keys, hide and restore, items per page, and the remembered settings. Keep the README LF.

## Review

After each commit an Opus reviewer reads the diff and reports bugs; fixes land as new commits.
