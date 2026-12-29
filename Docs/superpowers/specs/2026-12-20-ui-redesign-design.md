# Web UI redesign

Date: 2026-12-20. Branch: `ui-redesign` (from `master` after PR #21).

## Goal

Rework the local review page of `partition-auditor` so it looks and works like a modern desktop tool: a sidebar, a dense file table across the full width, a side panel for details and a pinned action bar. Light and dark themes. Page text stays English.

## Constraints

- No framework, no build step, no npm. The page stays offline: no CDN, no web fonts, no remote assets. Icons are inline SVG or text symbols; fonts are the system fonts.
- The server stays `ThreadingHTTPServer` on 127.0.0.1 with its Host and Origin checks.
- `innerHTML` is only used to clear an element. Server data goes in through `textContent`.
- Nothing on the scanned source is ever written.
- Element ids stay, except where this spec renames them. Tests that pin a renamed id are updated on purpose.

## Structure

The page moves out of the `_PAGE` string in `ui.py` into package files in `src/partition_auditor/web/`: `index.html`, `app.css`, `app.js`. `pyproject.toml` lists them as package data. `ui.py` reads them through `importlib.resources` at import and joins them into one document (`<!--APP_CSS-->` and `<!--APP_JS-->` in `index.html` mark where the CSS and JS go), so `_PAGE` and the tests that read it stay as they are. The server still sends one document from `/`; hatchling ships everything under the package, so `pyproject.toml` needs no change.

## Layout (style and layout chosen in the mockups)

- **Sidebar** (left): Scan, Files (with the file count), Export; Help and the theme switch at the bottom. A button collapses it to icons only.
- **Files page**
  - A filter bar. Extension is a drop-down with a count per extension.
  - A line with the folder crumbs, the file count and size, the Folders toggle, "Show N hidden" and "Items on page".
  - The table spans the full width: sticky header, 28 px rows, status pills, user-resizable columns.
  - A details panel on the right replaces the details modal. A button collapses it.
  - The Folders view works as today and replaces the table. Folder marks and the folder checkbox are unchanged.
  - An action bar pinned at the bottom: "N selected", Mark keep, Mark not needed, Clear mark, Hide, "Export selected".
- **Export page**: file choice, format, destination, progress, and the size notes. "Export selected" on the Files page opens it with "Selected files" chosen.
- `browse` and `lightbox` stay modal dialogs.
- Ids: `panel-review` becomes `panel-files` and `panel-export`; `tab-review` becomes `tab-files` and `tab-export`.
- Themes: `prefers-color-scheme` by default, with a switch (light, dark, system) in the sidebar.

## Behaviour

- **Active file and selection are separate.** The active file has a frame and fills the details panel. The selection is a set of paths, as today. Selection survives page and filter changes; "Select all M filtered" gathers paths across pages.
- **Selecting:** checkbox, Ctrl+click, Space, Shift+click for a range, Shift+Up/Down to extend, Ctrl+A for the page, a header checkbox for the page. Plain click or Up/Down only moves the active file.
- **Keys k, n, u** mark the selection, or the active file when nothing is selected. The list reloads from the server after the mark is saved.
- **Items on page:** 25, 50, 80 (default), 200, 500. Stored in `localStorage`. A change returns to page 1. The server caps the page size.
- **Hide reviewed** is on by default and sends the existing Owner=none filter. "Show N hidden" comes from the existing owner counts and turns the filter off. A marked file shows "Restore", which posts `decision: null` to `/api/decide`. Marks are not deleted anywhere else, and the export uses the marks as before.
- **Extension list:** the server returns the extensions with counts (a small new field in the `/api/files` or `/api/folders` answer). The filter still sends `ext`.
- **Remembered in `localStorage`:** column widths, sidebar and details state, items on page, theme. Values read back are validated; bad data falls back to the defaults.

## Stages

Each stage is its own commit and leaves the tests green.

1. Move the page into `web/index.html`, `app.css`, `app.js` with no visual change; package data; routes; tests read the files.
2. New CSS: layout A, style A, light and dark themes, collapsible sidebar. Ids unchanged.
3. Split into the Files and Export pages, details side panel, pinned action bar. Update the tests for the renamed ids.
4. Selection: active file, Shift, Ctrl, Space, arrows, k n u.
5. Items on page, extension list (server field plus test), Hide reviewed and Restore, resizable columns.
6. Docs: the Help tab and the README.

## Testing

- Existing tests stay, with the id changes from stage 3.
- New tests for server logic: the page-size cap and the extension counts.
- Page behaviour is checked in headless Edge over the DevTools protocol on a copy of the synthetic audit `F:\D_SMALL_OUT\p4`, with requests to 127.0.0.1 bypassing the proxy.

## Out of scope

Polish page text, filters in the URL hash, links to report files, a framework, any change to the scan or the export logic.
