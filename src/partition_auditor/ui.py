"""Local page to run a scan and export the files worth keeping. Binds to 127.0.0.1 only.

The scan uses the same options as ``partition-auditor scan``. Pause holds the
worker between committed files. Stop records an interrupted scan that can be
resumed. The page pages long file lists, remembers the last paths, and can browse for a folder.
Nothing on the scanned disk is written, moved, renamed, or deleted.
An export runs in the background through export.ExportJob, which only reads the scanned tree.
An export and a scan never run at the same time.
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .classifier import (
    LLMUnreachable,
    UrllibChatClient,
    check_endpoint,
    config_from_rules,
    list_models,
    resolve_api_key,
)
from .db import Database
from .export import ExportJob, ExportRequestError, ExportSettings, plan_export
from .report import rebuild_reports
from .scan_session import ScanRequestError, ScanSession, parse_scan_settings

BIND_HOST = "127.0.0.1"

_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Partition Auditor</title>
<style>
:root {
  color-scheme: light;
  --bg: #f3f5f8;
  --card: #fff;
  --text: #1b2430;
  --muted: #5c6b7c;
  --line: #d5dbe3;
  --accent: #1d4f91;
  --danger: #9f2d2d;
  --ok: #0f6b4c;
  --warn: #8a5a00;
  --soft: #e7eef6;
}
* { box-sizing: border-box; }
body { margin: 0; color: var(--text); background: var(--bg); font: 15px/1.45 "Segoe UI", sans-serif; }
header { position: sticky; top: 0; z-index: 3; background: var(--card); border-bottom: 1px solid var(--line); padding: 0.75rem 1.2rem 0.65rem; }
h1 { font-size: 1.25rem; margin: 0; }
h2 { font-size: 1.05rem; margin: 0 0 0.45rem; }
main { padding: 1rem 1.2rem 2.5rem; max-width: 1180px; }
.lede { color: var(--muted); margin: 0.2rem 0 0; }
.tabs { display: flex; gap: 0.4rem; margin: 0.65rem 0 0.45rem; }
#tab-help { margin-left: auto; }
.help h3 { font-size: 0.95rem; margin: 0.85rem 0 0.25rem; }
.help p, .help li { margin: 0.25rem 0; }
.help ul { margin: 0.2rem 0 0.5rem; padding-left: 1.15rem; }
.help code { font-size: 0.9em; }
.status { display: flex; flex-wrap: wrap; gap: 0.75rem; align-items: center; }
.pill { border-radius: 999px; padding: 0.1rem 0.55rem; background: var(--soft); font-weight: 650; }
.pill.running { background: #dbeafe; color: #1d4f91; }
.pill.paused { background: #fef3c7; color: #8a5a00; }
.pill.finished { background: #d1fae5; color: #0f6b4c; }
.pill.failed { background: #fee2e2; color: #9f2d2d; }
.pill.stopped { background: #e5e7eb; color: #374151; }
.pathline, .message { margin: 0.3rem 0 0; overflow-wrap: anywhere; }
.pathline:empty, .message:empty { display: none; }
.bar-wrap { height: 8px; margin: 0.5rem 0 0; background: var(--soft); border-radius: 999px; overflow: hidden; }
.bar { height: 100%; width: 0; background: var(--accent); border-radius: 999px; transition: width 0.3s ease; }
.bar.busy { width: 30%; border-radius: 999px; animation: bar-slide 1.2s ease-in-out infinite alternate; }
@keyframes bar-slide { from { margin-left: 0; } to { margin-left: 70%; } }
.card { background: var(--card); border: 1px solid var(--line); border-radius: 8px; padding: 0.85rem; margin: 0.75rem 0; }
.fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 0.7rem; }
label { display: flex; flex-direction: column; gap: 0.25rem; font-size: 0.82rem; color: var(--muted); }
input, select, button { font: inherit; color: var(--text); }
input, select { border: 1px solid var(--line); border-radius: 6px; padding: 0.4rem 0.5rem; background: #fff; width: 100%; }
button { border: 1px solid var(--line); background: #fff; border-radius: 6px; padding: 0.4rem 0.7rem; cursor: pointer; }
button:hover:not(:disabled) { border-color: #8ea0b3; }
button:disabled { opacity: 0.45; cursor: default; }
button:focus-visible, input:focus-visible, select:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
.tab { background: transparent; border-color: transparent; }
.tab.on { background: var(--soft); border-color: var(--line); color: var(--accent); font-weight: 650; }
.primary { background: var(--accent); color: #fff; border-color: var(--accent); }
.danger { color: var(--danger); border-color: #e4b4b4; }
.row { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: end; margin-top: 0.7rem; }
.with-btn, .with-unit { display: flex; gap: 0.35rem; }
.with-btn input, .with-unit input { flex: 1; min-width: 0; }
.with-unit select { width: 5.2rem; }
.phases { display: flex; flex-wrap: wrap; gap: 0.35rem; }
.phase { font-size: 0.78rem; color: var(--muted); padding: 0.12rem 0.45rem; border-radius: 999px; background: #eef2f6; }
.phase.on { background: #dbeafe; color: var(--accent); font-weight: 650; }
.table-wrap { overflow: auto; max-height: calc(100vh - 15rem); border: 1px solid var(--line); border-radius: 8px; background: var(--card); }
table { border-collapse: collapse; width: 100%; }
th, td { border-bottom: 1px solid var(--line); padding: 0.4rem 0.5rem; text-align: left; vertical-align: top; }
th { position: sticky; top: 0; background: #f7f9fb; z-index: 1; }
th button { background: transparent; border: 0; padding: 0; font-weight: 650; }
tr.folder td { background: #f4f7fb; font-weight: 650; }
.name { font-weight: 650; }
.folder-name, .sample { color: var(--muted); font-size: 0.85rem; }
img.thumb { max-width: 96px; max-height: 64px; cursor: zoom-in; display: block; }
.badge, .chip { display: inline-block; border-radius: 999px; padding: 0.05rem 0.45rem; font-size: 0.78rem; font-weight: 650; }
.badge.keep, .chip.keep { background: #d1fae5; color: var(--ok); }
.badge.review, .chip.review { background: #fef3c7; color: var(--warn); }
.badge.delete, .chip.delete { background: #fee2e2; color: var(--danger); }
.counts { display: flex; flex-wrap: wrap; gap: 0.35rem; margin: 0.55rem 0; }
.chip.group { background: var(--soft); color: var(--text); font-weight: 500; }
.chip.on { outline: 2px solid var(--accent); outline-offset: 1px; }
.why { color: var(--muted); font-size: 0.82rem; margin-top: 0.15rem; }
.meter { height: 8px; background: #e6ebf1; border-radius: 999px; overflow: hidden; margin: 0.45rem 0; }
.meter span { display: block; height: 100%; width: 0; background: var(--accent); }
.choices { grid-column: 1 / -1; border: 0; margin: 0; padding: 0; min-width: 0; }
.choices legend { padding: 0; margin-bottom: 0.25rem; font-size: 0.82rem; color: var(--muted); }
.choices label { display: inline-flex; flex-direction: row; align-items: center; gap: 0.35rem; margin-right: 1.2rem; font-size: 0.95rem; color: var(--text); }
.choices input { width: auto; }
.size-note { color: var(--muted); font-size: 0.85rem; }
#export-result ul { margin: 0.4rem 0 0; padding-left: 1.2rem; overflow-wrap: anywhere; }
#browse-list { list-style: none; padding: 0; margin: 0.6rem 0 0; max-height: 50vh; overflow: auto; }
#browse-list button { width: 100%; text-align: left; margin-bottom: 0.25rem; }
dialog { border: 1px solid var(--line); border-radius: 8px; max-width: 36rem; width: calc(100% - 2rem); }
dialog::backdrop { background: rgba(20, 28, 40, 0.35); }
#lightbox img { max-width: 100%; max-height: 70vh; }
.empty { color: var(--muted); padding: 1rem; }
details { margin-top: 0.7rem; }
summary { cursor: pointer; color: var(--accent); }
#details { max-width: 60rem; max-height: 90vh; }
#details h3 { margin: 0.9rem 0 0.3rem; font-size: 1rem; }
#details dl { display: grid; grid-template-columns: max-content 1fr; gap: 0.15rem 0.8rem; margin: 0; }
#details dt { color: var(--muted); }
#details dd { margin: 0; overflow-wrap: anywhere; }
#details pre { white-space: pre-wrap; overflow-wrap: anywhere; background: #f7f9fb; border-radius: 6px; padding: 0.6rem; max-height: 14rem; overflow: auto; }
#details .name-link { cursor: pointer; }
.name.open-details { cursor: pointer; }
.name.open-details:hover { text-decoration: underline; }
#rows tr[data-path]:focus { outline: 2px solid var(--accent); outline-offset: -2px; }
.folder-bar { display: flex; flex-wrap: wrap; gap: 0.6rem; align-items: center; }
#folders-card button.link { background: transparent; border: 0; padding: 0; color: var(--accent); }
#folders-card button.link:hover { text-decoration: underline; }
#folders-view { overflow: auto; max-height: calc(100vh - 15rem); margin-top: 0.6rem; }
#folder-rows button:not(.link) { padding: 0.1rem 0.45rem; margin-right: 0.25rem; font-size: 0.85rem; }
</style>
</head>
<body>
<header>
  <h1>Partition Auditor</h1>
  <p class="lede">Reads the scanned disk only. Nothing there is deleted, moved, or renamed.</p>
  <nav class="tabs">
    <button type="button" id="tab-scan" class="tab on" aria-selected="true">Scan</button>
    <button type="button" id="tab-review" class="tab" aria-selected="false">Review and export</button>
    <button type="button" id="tab-help" class="tab" aria-selected="false" title="How the scan, lists, review, and export work">Help</button>
  </nav>
  <div class="status" aria-live="polite">
    <strong id="scan-state" class="pill idle">idle</strong>
    <span>Phase <strong id="scan-phase">—</strong></span>
    <span>Files <strong id="scan-files">0</strong><span id="scan-total"></span></span>
    <span>Errors <strong id="scan-errors">0</strong></span>
    <span id="scan-pace"></span>
  </div>
  <div class="bar-wrap" role="progressbar" aria-label="Scan progress" aria-valuemin="0" aria-valuemax="100" id="scan-bar-wrap"><div id="scan-bar" class="bar"></div></div>
  <p id="scan-current" class="pathline"></p>
  <p id="scan-message" class="message"></p>
</header>
<main>
<section id="panel-scan">
  <div class="card">
    <h2>Scan</h2>
    <div class="fields">
      <label>Source
        <span class="with-btn"><input id="scan-source" spellcheck="false" placeholder="D:/"><button type="button" class="browse" data-target="scan-source">Browse</button></span>
      </label>
      <label>Output
        <span class="with-btn"><input id="scan-output" spellcheck="false" placeholder="E:/audit"><button type="button" class="browse" data-target="scan-output">Browse</button></span>
      </label>
      <label>SHA-256
        <select id="scan-sha256"><option value="lists" selected>lists</option><option value="all">all</option></select>
      </label>
      <label><span>Resume</span><input id="scan-resume" type="checkbox" checked></label>
    </div>
    <div class="row">
      <button id="scan-start" class="primary" type="button" title="Start a scan. The scanned disk is only read.">Start</button>
      <button id="scan-pause" type="button" disabled title="Hold after the current file is saved.">Pause</button>
      <button id="scan-continue" type="button" disabled title="Continue from the next file.">Continue</button>
      <button id="scan-stop" class="danger" type="button" disabled title="End the scan. A later scan can resume.">Stop</button>
      <span id="scan-done" hidden><button type="button" id="goto-review">Review files</button></span>
    </div>
    <details>
      <summary>Model and extra settings</summary>
      <div class="fields">
        <label><span>Disable AI</span><input id="scan-no-ai" type="checkbox"></label>
        <label>Base URL <input id="scan-base-url" value="http://127.0.0.1:8888/v1" spellcheck="false"></label>
        <label>Model <input id="scan-model" list="model-ids" placeholder="qwen3-4b" spellcheck="false"></label>
        <label>Pass 2 <input id="scan-model-pass2" list="model-ids" placeholder="qwen3-8b" spellcheck="false"></label>
        <label>API key <input id="scan-api-key" type="password" autocomplete="off"></label>
        <label>Batch <input id="scan-batch-size" type="number" min="1" max="50" value="10"></label>
        <label>Timeout <input id="scan-timeout" type="number" min="1" step="any" value="60"></label>
        <label>Temperature <input id="scan-temperature" type="number" min="0" max="2" step="any" placeholder="0"></label>
        <label title="Pass 2 and the folder pass. Empty = Temperature.">Pass 2 temperature <input id="scan-temperature-pass2" type="number" min="0" max="2" step="any" placeholder="same"></label>
        <label title="Model requests sent at once. 1 = one after another. A remote gateway may take 4.">Parallel requests <input id="scan-parallel-requests" type="number" min="1" max="8" value="1"></label>
      </div>
      <datalist id="model-ids"></datalist>
      <div class="row">
        <button id="scan-load-models" type="button" title="Ask the endpoint which models it serves.">Load models</button>
        <button id="scan-check" type="button" title="Send the short test request the scan sends at its start. No file data is sent.">Check</button>
      </div>
      <p id="model-check" class="message" role="status"></p>
      <p id="ai-note" class="lede" hidden>AI is off. The model settings are ignored.</p>
    </details>
  </div>
  <div class="card">
    <h2>Progress</h2>
    <div id="phases" class="phases"></div>
    <ul id="scan-error-list"></ul>
    <details>
      <summary>What the controls do</summary>
      <p>Same settings as <code>partition-auditor scan</code>. Pause waits until the current file is saved, then holds the scan. Stop ends it the way Ctrl+C does: what was already written stays consistent, and a later scan can resume. The database and reports go under the output directory.</p>
    </details>
  </div>
</section>
<section id="panel-review" hidden>
  <div class="card">
    <h2>Files worth keeping</h2>
    <p id="source" class="lede"></p>
    <div class="fields">
      <label>List
        <select id="list">
          <option value="1" selected>List 1 KEEP/REVIEW</option>
          <option value="near">Near threshold</option>
          <option value="2">List 2</option>
          <option value="3">Register 3</option>
          <option value="all">All files</option>
        </select>
      </label>
      <label>Verdict
        <select id="verdict">
          <option value="">Any</option>
          <option value="KEEP">KEEP</option>
          <option value="REVIEW">REVIEW</option>
          <option value="DELETE">DELETE</option>
        </select>
      </label>
      <label>Owner
        <select id="owner">
          <option value="">Any</option>
          <option value="keep">Marked keep</option>
          <option value="discard">Marked not needed</option>
          <option value="none">Not marked</option>
        </select>
      </label>
      <label>Category <input id="category"></label>
      <label>Pool
        <select id="pool">
          <option value="">Any</option>
          <option value="A">A</option>
          <option value="B">B</option>
          <option value="C">C</option>
        </select>
      </label>
      <label>Path contains <input id="path" spellcheck="false"></label>
      <label>Extension <input id="ext" placeholder="pdf" spellcheck="false"></label>
      <label>Min size
        <span class="with-unit"><input id="min" type="number" min="0" placeholder="0"><select id="min-unit"><option value="1">B</option><option value="1024">KB</option><option value="1048576" selected>MB</option><option value="1073741824">GB</option></select></span>
      </label>
      <label>Max size
        <span class="with-unit"><input id="max" type="number" min="0" placeholder="any"><select id="max-unit"><option value="1">B</option><option value="1024">KB</option><option value="1048576" selected>MB</option><option value="1073741824">GB</option></select></span>
      </label>
      <label>Search <input id="q" placeholder="name, path, or text"></label>
    </div>
    <div class="row">
      <button id="apply" type="button">Apply</button>
      <button id="clear-filters" type="button">Clear filters</button>
      <button id="refresh" type="button">Refresh</button>
      <button id="rebuild-reports" type="button">Rebuild reports</button>
      <span id="reports-status"></span>
    </div>
    <div id="owner-counts" class="counts"></div>
    <div id="verdict-counts" class="counts"></div>
    <div id="group-counts" class="counts" title="Why these REVIEW files need a person"></div>
    <div class="row">
      <button id="all" type="button">Select all filtered</button>
      <button id="none" type="button">Clear selection</button>
      <button id="mark-keep" type="button" title="Mark the selected files keep (key k on a row)">Mark keep</button>
      <button id="mark-discard" type="button" title="Mark the selected files not needed (key n on a row)">Mark not needed</button>
      <button id="mark-clear" type="button" title="Remove the mark from the selected files (key u on a row)">Clear mark</button>
      <span id="count"></span>
      <button type="button" id="prev">Previous</button>
      <span id="page-label"></span>
      <button type="button" id="next">Next</button>
    </div>
    <p id="log" class="message" role="status"></p>
    <p class="lede">Selection stays when you change page or filters. A folder checkbox selects that folder on every page. To save the selected files, choose “Selected files” under Export below the list.</p>
  </div>
  <div class="card" id="folders-card">
    <div class="folder-bar">
      <button type="button" id="folders-toggle" title="Show the size of each folder here">Folders</button>
      <span id="under-crumbs" title="The list shows the files below this folder"></span>
      <span id="under-total" class="lede"></span>
    </div>
    <p id="folder-note" class="message" role="status"></p>
    <div id="folders-view" hidden>
      <table>
        <thead>
          <tr><th>Folder</th><th>Files</th><th>Size</th><th>KEEP</th><th>REVIEW</th><th>DELETE</th><th>Marks</th><th>Mark the listed files</th></tr>
        </thead>
        <tbody id="folder-rows"></tbody>
      </table>
    </div>
  </div>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th></th>
          <th>Preview</th>
          <th><button type="button" data-sort="rel_path">File</button></th>
          <th><button type="button" data-sort="verdict">Verdict</button></th>
          <th>Owner</th>
          <th><button type="button" data-sort="category">Category</button></th>
          <th><button type="button" data-sort="pool">Pool</button></th>
          <th><button type="button" data-sort="size">Size</button></th>
          <th>Summary</th>
        </tr>
      </thead>
      <tbody id="rows"></tbody>
    </table>
  </div>
  <div class="card">
    <h2>Export</h2>
    <div class="fields">
      <fieldset id="export-select" class="choices">
        <legend>Files to export</legend>
        <label><input type="radio" name="export-select" value="list1">List 1 without “not needed” <span class="size-note" data-export-size="list1"></span></label>
        <label><input type="radio" name="export-select" value="keep">KEEP only <span class="size-note" data-export-size="keep"></span></label>
        <label><input type="radio" name="export-select" value="paths">Selected files <span class="size-note" data-export-size="paths"></span></label>
      </fieldset>
      <label>Format
        <select id="export-format"><option value="folder" selected>Folder</option><option value="7z">7z archive</option></select>
      </label>
      <label>Destination folder
        <span class="with-btn"><input id="dest" spellcheck="false" placeholder="E:/rescue"><button type="button" class="browse" data-target="dest">Browse</button></span>
      </label>
      <label title="7z only. Photos and videos barely compress; fast is several times quicker than normal.">Compression
        <select id="export-level" disabled><option value="fast" selected>fast</option><option value="normal">normal</option><option value="store">store</option></select>
      </label>
      <label title="7z only. Empty: one archive file. 4g fits a FAT32 stick.">Split into
        <input id="export-volume" spellcheck="false" placeholder="e.g. 4g" disabled>
      </label>
    </div>
    <div class="row">
      <button id="export-start" class="primary" type="button" disabled title="Export in the background. The scanned disk is only read.">Start export</button>
      <button id="export-stop" class="danger" type="button" disabled title="A folder export ends after the file in progress and resumes when started again. A stopped archive is deleted.">Stop</button>
    </div>
    <div class="meter" id="export-bar" role="progressbar" aria-label="Export progress" aria-valuemin="0" aria-valuemax="100" hidden><span></span></div>
    <p id="export-progress" class="message"></p>
    <p id="export-current" class="pathline"></p>
    <p id="export-message" class="message" role="status"></p>
    <div id="export-result" aria-live="polite"></div>
    <p class="lede">The export keeps running when this page is closed. A folder export skips files already identical at the destination; a 7z export writes a new archive and tests it.</p>
  </div>
</section>
<section id="panel-help" class="help" hidden>
  <div class="card">
    <h2>Help</h2>
    <p>This page listens only on this computer. It can start a scan, record which files you want to keep, and export files to another disk. It cannot delete, move, or rename anything on the scanned disk.</p>
    <h3>Scan</h3>
    <ul>
      <li><strong>Source</strong> is the drive or folder to audit. It is only read.</li>
      <li><strong>Output</strong> is a folder on another disk for the database and reports. Output must not be inside the source.</li>
      <li><strong>SHA-256</strong> <code>lists</code> hashes files that land on a report. <code>all</code> hashes every file and is much slower.</li>
      <li><strong>Resume</strong>, when checked, skips files already stored. Uncheck it to re-read every file.</li>
      <li><strong>Start</strong> begins the scan. <strong>Pause</strong> holds after the current file is saved. <strong>Continue</strong> goes on from the next file. <strong>Stop</strong> ends it the way Ctrl+C does: what was already written stays consistent, and a later scan can resume.</li>
    </ul>
    <h3>Model</h3>
    <p>These are the extra settings from <code>partition-auditor scan</code>. Disable AI skips the model; rules still run, and files that need a person stay for review. Pass 1 is the bulk model. Pass 2 is only for files that are still uncertain. Leave a model field empty to use the default from the rules file. Temperature is sent with every model request; empty means 0, and some models accept only 1. The API key is not shown in the scan status. Load models asks the endpoint which models it serves; Check sends each model the short test request the scan sends at its start. While a scan runs the page shows an estimate of the time left, and the browser tab title shows the progress.</p>
    <p>Options given to <code>partition-auditor ui</code> on the command line fill this form each time the page opens; the others keep the values the page remembers. An API key given there stays in the program: leave the field empty to use it.</p>
    <h3>Lists</h3>
    <ul>
      <li><strong>List 1 KEEP/REVIEW</strong> — files that may be worth rescuing.</li>
      <li><strong>Near threshold</strong> — confidence from 70% to 90%.</li>
      <li><strong>List 2</strong> — delete candidates only when every safety rule holds and confidence is at least 90%. Nothing on the scanned disk is deleted.</li>
      <li><strong>Register 3</strong> — files that could not be read or classified.</li>
    </ul>
    <p>A model DELETE is only a proposal until the decision step. Formats the scan does not open, including doc, xls, ppt, pst, 7z and rar, stay REVIEW and are never deletion candidates.</p>
    <h3>Review and export</h3>
    <p>Under the verdict counts, REVIEW files are grouped by why they need a person, for example a safety rule that blocked a delete proposal or a model that was unsure. Click a group to show only it; Select all filtered then selects the whole group. Each row ends with the reasons the scan recorded. A REVIEW that a safety rule moved off List 2 shows no percentage: that number belonged to the blocked delete proposal. A size is shown next to every count.</p>
    <p>Changing page or filters does not clear the selection. A folder checkbox selects that folder on every page. Select all filtered selects every match, not only this page.</p>
    <p>Marks are your own decision per file: keep or not needed. Mark keep, Mark not needed and Clear mark act on the selected files; the Owner filter shows the marked or the unmarked files. The chips read "Marked keep N · not needed M · REVIEW not marked K"; the last one counts the REVIEW files nobody has marked yet. Marks are stored in the audit database and kept when the folder is scanned again; a file that changed since you marked it shows "(file changed)". A mark does not change the verdict.</p>
    <p>Keys: with a row focused, <kbd>k</kbd> marks keep, <kbd>n</kbd> marks not needed, <kbd>u</kbd> clears the mark, <kbd>j</kbd> or the down arrow moves to the next row, the up arrow to the previous one, Space selects or unselects the row, Enter opens the details. Click a file name to open the details too: every field of the file's record, its mark, and a button that copies the path.</p>
    <p>Folders shows the folders below the current one with their number of files and size under the current filters. Click a folder to go into it; the breadcrumbs lead back. At most the 1,000 largest folders are listed. Keep, Not needed and Clear on a folder row mark the listed files below it; the page asks first, and an earlier mark on those files is replaced.</p>
    <p>Export copies files to another disk; nothing is preselected. Choose the files: List 1 without “not needed” (List 1 minus the files marked not needed, plus the files marked keep), KEEP only (the KEEP verdict plus the files marked keep, minus those marked not needed), or the files you selected. Then choose a destination, and Start export. The destination must not be inside the scanned partition and its drive needs enough free space. An export is refused while a scan runs, and a scan while an export runs. Stop ends the export; it keeps running when this page is closed.</p>
    <p>Format Folder keeps the relative path and timestamps and checks each file with SHA-256. Run it again to skip files that are already identical. <code>_partition_auditor_export.csv</code> at the destination lists every file with its status; <code>copy_log.csv</code> under the output folder logs the copies. Stop ends after the file in progress. Format 7z writes one new archive <code>partition-audit-YYYYMMDD-HHMMSS.7z</code> at the destination (compression fast, normal or store; Split into, for example 4g, makes volumes), tests it with 7-Zip and compares its listing with the audit: a missing file is failed, a file of another size changed since the scan. The manifest is inside the archive and <code>partition-audit-YYYYMMDD-HHMMSS.csv</code> next to it lists the status of each file. Stop deletes the unfinished archive. There is no password, and 7-Zip never writes to the scanned disk. The same from the command line: <code>partition-auditor export --out AUDIT --to DEST --select list1|keep</code>.</p>
    <h3>Reports</h3>
    <p>Under the output folder: <code>database/file_audit.sqlite</code>, <code>keep_review.md</code>, <code>delete_candidates_over_90.md</code>, <code>unscanned_and_errors.md</code>, <code>files.csv</code>, <code>report.html</code> and <code>logs/scan.log</code>. Rebuild reports (or <code>partition-auditor report --out AUDIT</code>) rewrites them from the database with your marks: an <code>owner_decision</code> column in <code>files.csv</code>, "Owner: keep" or "Owner: not needed" in <code>keep_review.md</code>, and "Marked by the owner" in <code>report.md</code>. It is refused while a scan runs.</p>
  </div>
</section>
</main>
<dialog id="browse">
  <form method="dialog">
    <p id="browse-path"></p>
    <div class="row">
      <button type="button" id="browse-up">Up</button>
      <button type="button" id="browse-drives">Drives</button>
      <button type="button" id="browse-use" class="primary">Use this folder</button>
      <button value="cancel">Cancel</button>
    </div>
    <label>Go to <input id="browse-jump" spellcheck="false"></label>
    <ul id="browse-list"></ul>
  </form>
</dialog>
<dialog id="lightbox">
  <form method="dialog">
    <img id="lightbox-img" alt="">
    <div class="row"><button value="close">Close</button></div>
  </form>
</dialog>
<dialog id="details">
  <div id="details-title" class="name"></div>
  <div id="details-body"></div>
  <h3>Owner</h3>
  <div id="details-owner"></div>
  <div id="details-owner-actions"></div>
  <form method="dialog" class="row">
    <button type="button" id="details-copy">Copy path</button>
    <button value="close">Close</button>
  </form>
</dialog>
<script>
const PAGE = 80;
const STORE = "partition-auditor-ui";
const phaseNames = {counting:"Counting", inventory:"Inventory", content:"Content", installation:"Installation", manual_review:"Manual review", classification:"Classification", decisions:"Decisions", reports:"Reports"};
const listNames = {"1":"List 1 KEEP/REVIEW", near:"Near threshold", "2":"List 2", "3":"Register 3", all:"All files"};
const scanInputs = ["scan-source","scan-output","scan-sha256","scan-resume","scan-no-ai","scan-base-url","scan-model","scan-model-pass2","scan-api-key","scan-batch-size","scan-timeout","scan-temperature","scan-temperature-pass2","scan-parallel-requests"];
let files = [];
let total = 0;
let page = 0;
let sortKey = "rel_path";
let sortDir = "asc";
let loadGen = 0;
let emptyMessage = "No files match these filters.";
let groupFilter = "";
const selected = new Map();
const fullFolders = new Set();
const folderGen = new Map();
let scanFormReady = false;
let scanSeen = "idle";
let tabChosen = false;
let runSince = 0;
let rateSample = null;
let browseTarget = null;
let browsePath = "";
let browseParent = null;

function folderOf(file) {
  const rel = String(file.rel_path || file.name || "");
  let slash = rel.lastIndexOf("/");
  const back = rel.lastIndexOf(String.fromCharCode(92));
  if (back > slash) slash = back;
  return slash >= 0 ? rel.slice(0, slash) : "";
}
function formatSize(n) {
  const bytes = Number(n) || 0;
  if (bytes < 1024) return bytes + " B";
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) { value /= 1024; index += 1; }
  return (value >= 10 ? value.toFixed(0) : value.toFixed(1)) + " " + units[index];
}
function formatElapsed(sec) {
  if (!sec) return "";
  const minutes = Math.floor(sec / 60);
  if (minutes >= 60) return Math.floor(minutes / 60) + "h " + (minutes % 60) + "m";
  return minutes + "m " + String(sec % 60).padStart(2, "0") + "s";
}
function params() {
  const q = new URLSearchParams();
  ["list","verdict","owner","category","pool","path","ext","q"].forEach(id => {
    const el = document.getElementById(id);
    if (el && el.value) q.set(id, el.value);
  });
  ["min","max"].forEach(id => {
    const el = document.getElementById(id);
    if (!el || el.value === "") return;
    const unitEl = document.getElementById(id + "-unit");
    const unit = unitEl ? Number(unitEl.value) || 1 : 1;
    const n = Number(el.value);
    if (!Number.isFinite(n)) return;
    q.set(id, String(Math.round(n * unit)));
  });
  if (groupFilter) q.set("group", groupFilter);
  if (underFolder) q.set("under", underFolder);
  return q;
}
function remember() {
  const data = {
    source: document.getElementById("scan-source").value,
    dest: document.getElementById("dest").value,
    list: document.getElementById("list").value,
    owner: document.getElementById("owner").value,
    under: underFolder,
    sha256: document.getElementById("scan-sha256").value,
    resume: document.getElementById("scan-resume").checked,
    noAi: document.getElementById("scan-no-ai").checked,
    baseUrl: document.getElementById("scan-base-url").value,
    model: document.getElementById("scan-model").value,
    modelPass2: document.getElementById("scan-model-pass2").value,
    batch: document.getElementById("scan-batch-size").value,
    timeout: document.getElementById("scan-timeout").value,
    temperature: document.getElementById("scan-temperature").value,
    temperaturePass2: document.getElementById("scan-temperature-pass2").value,
    parallelRequests: document.getElementById("scan-parallel-requests").value
  };
  data.exportFormat = document.getElementById("export-format").value;
  data.exportLevel = document.getElementById("export-level").value;
  data.exportVolume = document.getElementById("export-volume").value;
  try { localStorage.setItem(STORE, JSON.stringify(data)); } catch (err) {}
}
function restoreLocal() {
  let data = {};
  try { data = JSON.parse(localStorage.getItem(STORE) || "{}"); } catch (err) { return; }
  if (data.source) document.getElementById("scan-source").value = data.source;
  if (data.dest) document.getElementById("dest").value = data.dest;
  if (data.list) document.getElementById("list").value = data.list;
  if (data.owner) document.getElementById("owner").value = data.owner;
  if (typeof data.under === "string") underFolder = data.under;
  if (data.sha256) document.getElementById("scan-sha256").value = data.sha256;
  if (typeof data.resume === "boolean") document.getElementById("scan-resume").checked = data.resume;
  if (typeof data.noAi === "boolean") document.getElementById("scan-no-ai").checked = data.noAi;
  if (data.baseUrl) document.getElementById("scan-base-url").value = data.baseUrl;
  if (data.model) document.getElementById("scan-model").value = data.model;
  if (data.modelPass2) document.getElementById("scan-model-pass2").value = data.modelPass2;
  if (data.batch) document.getElementById("scan-batch-size").value = data.batch;
  if (data.timeout) document.getElementById("scan-timeout").value = data.timeout;
  if (typeof data.temperature === "string") document.getElementById("scan-temperature").value = data.temperature;
  if (typeof data.temperaturePass2 === "string") document.getElementById("scan-temperature-pass2").value = data.temperaturePass2;
  if (data.parallelRequests) document.getElementById("scan-parallel-requests").value = data.parallelRequests;
  if (data.exportFormat) document.getElementById("export-format").value = data.exportFormat;
  if (data.exportLevel) document.getElementById("export-level").value = data.exportLevel;
  if (typeof data.exportVolume === "string") document.getElementById("export-volume").value = data.exportVolume;
}
function showTab(name) {
  ["scan", "review", "help"].forEach(id => {
    document.getElementById("panel-" + id).hidden = name !== id;
    const tab = document.getElementById("tab-" + id);
    tab.classList.toggle("on", name === id);
    tab.setAttribute("aria-selected", name === id ? "true" : "false");
  });
}
function fileCount(n) {
  const count = Number(n) || 0;
  return count.toLocaleString() + (count === 1 ? " file" : " files");
}
function labelLists(lists, sizes) {
  if (!lists) return;
  Array.from(document.getElementById("list").options).forEach(opt => {
    const base = listNames[opt.value] || opt.value;
    const n = lists[opt.value];
    opt.textContent = n == null ? base : base + " · " + fileCount(n) + " · " + formatSize((sizes || {})[opt.value]);
  });
}
function renderCounts(counts, sizes) {
  const host = document.getElementById("verdict-counts");
  host.innerHTML = "";
  const active = document.getElementById("verdict").value;
  Object.keys(counts || {}).sort().forEach(key => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "chip " + (key || "unset").toLowerCase();
    btn.textContent = (key || "Unset") + " " + Number(counts[key]).toLocaleString() + " · " + formatSize((sizes || {})[key]);
    if (key && key === active) btn.classList.add("on");
    btn.addEventListener("click", () => {
      groupFilter = "";
      const verdict = document.getElementById("verdict");
      verdict.value = key;
      if (verdict.value !== key && key) {
        const opt = document.createElement("option");
        opt.value = key;
        opt.textContent = key;
        verdict.appendChild(opt);
        verdict.value = key;
      }
      load(true);
    });
    host.appendChild(btn);
  });
}
function renderGroups(groups, sizes) {
  // REVIEW files grouped by why they need a person; a chosen group narrows the list,
  // so "Select all filtered" then selects that whole group.
  const host = document.getElementById("group-counts");
  host.innerHTML = "";
  Object.keys(groups || {}).sort((a, b) => groups[b] - groups[a]).forEach(key => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "chip group" + (key === groupFilter ? " on" : "");
    btn.textContent = key + " " + Number(groups[key]).toLocaleString() + " · " + formatSize((sizes || {})[key]);
    btn.title = key === groupFilter ? "Show every group again" : "Show only this group";
    btn.addEventListener("click", () => { groupFilter = key === groupFilter ? "" : key; load(true); });
    host.appendChild(btn);
  });
}
function updateCount() {
  let bytes = 0;
  selected.forEach(size => { bytes += Number(size) || 0; });
  const from = total ? page * PAGE + 1 : 0;
  const to = total ? Math.min(total, page * PAGE + files.length) : 0;
  const shown = total ? (from + "–" + to + " of " + total.toLocaleString()) : "0 shown";
  document.getElementById("count").textContent = selected.size + " selected · " + formatSize(bytes) + " · " + shown;
  const pages = Math.max(1, Math.ceil(total / PAGE));
  document.getElementById("page-label").textContent = total ? ("Page " + (page + 1) + " of " + pages) : "";
  document.getElementById("prev").disabled = page <= 0;
  document.getElementById("next").disabled = !total || (page + 1) * PAGE >= total;
  exportReady();
}
function render() {
  const body = document.getElementById("rows");
  body.innerHTML = "";
  if (!files.length) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 9;
    td.className = "empty";
    td.textContent = emptyMessage;
    tr.appendChild(td);
    body.appendChild(tr);
    updateCount();
    return;
  }
  let lastFolder = null;
  files.forEach(file => {
    const folder = folderOf(file);
    if (folder !== lastFolder) {
      lastFolder = folder;
      const head = document.createElement("tr");
      head.className = "folder";
      const cell = document.createElement("td");
      const box = document.createElement("input");
      box.type = "checkbox";
      box.className = "folder";
      box.dataset.folder = folder;
      box.title = "Select every file in this folder";
      const visible = files.filter(item => folderOf(item) === folder);
      const picked = visible.filter(item => selected.has(item.path)).length;
      box.checked = fullFolders.has(folder) || (visible.length > 0 && picked === visible.length);
      box.indeterminate = !box.checked && picked > 0;
      box.addEventListener("change", () => setFolderSelected(folder, box.checked));
      cell.appendChild(box);
      const label = document.createElement("td");
      label.colSpan = 8;
      label.textContent = folder || "(top)";
      head.appendChild(cell);
      head.appendChild(label);
      body.appendChild(head);
    }
    const tr = document.createElement("tr");
    tr.tabIndex = 0;
    tr.dataset.path = file.path;
    const pick = document.createElement("td");
    const fileBox = document.createElement("input");
    fileBox.type = "checkbox";
    fileBox.className = "file";
    fileBox.dataset.path = file.path;
    fileBox.dataset.folder = folder;
    fileBox.checked = selected.has(file.path);
    fileBox.addEventListener("change", () => {
      if (fileBox.checked) selected.set(file.path, Number(file.size) || 0);
      else { selected.delete(file.path); fullFolders.delete(folder); }
      updateCount();
      document.querySelectorAll(".folder").forEach(headBox => {
        if (headBox.dataset.folder !== folder) return;
        const mates = Array.from(document.querySelectorAll(".file")).filter(item => item.dataset.folder === folder);
        const n = mates.filter(item => item.checked).length;
        headBox.checked = mates.length > 0 && n === mates.length;
        headBox.indeterminate = n > 0 && n < mates.length;
      });
    });
    pick.appendChild(fileBox);
    const preview = document.createElement("td");
    if (file.thumbnail) {
      const img = document.createElement("img");
      img.className = "thumb";
      img.alt = "";
      img.src = file.thumbnail;
      img.addEventListener("click", () => {
        document.getElementById("lightbox-img").src = file.thumbnail;
        document.getElementById("lightbox").showModal();
      });
      preview.appendChild(img);
    }
    const pathCell = document.createElement("td");
    const name = document.createElement("div");
    name.className = "name";
    name.textContent = file.name || file.rel_path || "";
    name.classList.add("open-details");
    name.addEventListener("click", () => openDetails(file.path));
    const where = document.createElement("div");
    where.className = "folder-name";
    where.textContent = folder;
    pathCell.title = file.rel_path || file.path || "";
    pathCell.appendChild(name);
    pathCell.appendChild(where);
    const verdict = document.createElement("td");
    if (file.verdict) {
      const badge = document.createElement("span");
      badge.className = "badge " + String(file.verdict).toLowerCase();
      let text = file.verdict;
      const pct = file.confidence != null && file.confidence !== "" ? Math.round(Number(file.confidence) * 100) + "%" : "";
      // The confidence of a blocked delete proposal would read as certainty about the REVIEW.
      if (file.demoted) badge.title = "Delete proposal" + (pct ? " " + pct : "") + " blocked by a safety rule";
      else if (pct) text += " " + pct;
      badge.textContent = text;
      verdict.appendChild(badge);
    }
    const ownerCell = document.createElement("td");
    ownerCell.textContent = ownerText(file);
    const category = document.createElement("td");
    category.textContent = file.category || "";
    const pool = document.createElement("td");
    pool.textContent = file.pool || "";
    const size = document.createElement("td");
    size.textContent = formatSize(file.size);
    const summary = document.createElement("td");
    summary.textContent = file.summary || "";
    if (file.content_sample) {
      const sample = document.createElement("div");
      sample.className = "sample";
      sample.textContent = String(file.content_sample).slice(0, 180);
      summary.appendChild(sample);
    }
    if (file.why) {
      const why = document.createElement("div");
      why.className = "why";
      why.textContent = "Why: " + file.why;
      summary.appendChild(why);
    }
    [pick, preview, pathCell, verdict, ownerCell, category, pool, size, summary].forEach(cell => tr.appendChild(cell));
    body.appendChild(tr);
  });
  updateCount();
}
const OWNER_WORDS = {keep: "keep", discard: "not needed"};
function ownerText(file) {
  if (!file.owner) return "";
  return (OWNER_WORDS[file.owner] || file.owner) + (file.owner_stale ? " (file changed)" : "");
}
function renderOwnerCounts(counts) {
  const host = document.getElementById("owner-counts");
  host.innerHTML = "";
  if (!counts) return;
  const owner = document.getElementById("owner");
  const verdict = document.getElementById("verdict");
  [["keep", "Marked keep " + Number(counts.keep || 0).toLocaleString()],
   ["discard", "not needed " + Number(counts.discard || 0).toLocaleString()],
   ["none", "REVIEW not marked " + Number(counts.review_unmarked || 0).toLocaleString()]].forEach(([key, text]) => {
    // "none" also filters the verdict: the REVIEW files nobody has marked yet are the work left.
    const on = owner.value === key && (key !== "none" || verdict.value === "REVIEW");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "chip group" + (on ? " on" : "");
    btn.textContent = text;
    btn.title = on ? "Show every file again" : "Show only these files";
    btn.addEventListener("click", () => {
      owner.value = on ? "" : key;
      if (key === "none") verdict.value = on ? "" : "REVIEW";
      remember();
      load(true);
    });
    host.appendChild(btn);
  });
}
async function markPaths(paths, decision) {
  if (!paths.length) return false;
  let response;
  try {
    response = await fetch("/api/decide", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({paths: paths, decision: decision})
    });
  } catch (err) {
    document.getElementById("log").textContent = "Could not save the mark.";
    return false;
  }
  if (!response.ok) {
    document.getElementById("log").textContent = "Could not save the mark.";
    return false;
  }
  document.getElementById("log").textContent = "";
  await load(false);
  loadExportSummary();
  return true;
}
function focusRow(path) {
  const row = Array.from(document.querySelectorAll("#rows tr[data-path]")).find(item => item.dataset.path === path);
  if (row) row.focus();
}
function markSelected(decision) {
  return markPaths(Array.from(selected.keys()), decision);
}
function fillOwnerActions(path) {
  const host = document.getElementById("details-owner-actions");
  host.innerHTML = "";
  [["Mark keep", "keep"], ["Mark not needed", "discard"], ["Clear mark", null]].forEach(([text, decision]) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = text;
    btn.addEventListener("click", async () => {
      if (await markPaths([path], decision)) openDetails(path);
    });
    host.appendChild(btn);
  });
}
document.getElementById("mark-keep").addEventListener("click", () => markSelected("keep"));
document.getElementById("mark-discard").addEventListener("click", () => markSelected("discard"));
document.getElementById("mark-clear").addEventListener("click", () => markSelected(null));
document.addEventListener("keydown", async ev => {
  if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
  const row = ev.target && ev.target.closest ? ev.target.closest("#rows tr[data-path]") : null;
  if (!row) return;
  const tag = ev.target.tagName;
  if (tag === "INPUT" || tag === "SELECT" || tag === "TEXTAREA" || tag === "BUTTON") return;
  const path = row.dataset.path;
  const marks = {k: "keep", n: "discard", u: null};
  if (Object.prototype.hasOwnProperty.call(marks, ev.key)) {
    ev.preventDefault();
    if (await markPaths([path], marks[ev.key])) focusRow(path);
  } else if (ev.key === "j" || ev.key === "ArrowDown" || ev.key === "ArrowUp") {
    ev.preventDefault();
    const rows = Array.from(document.querySelectorAll("#rows tr[data-path]"));
    const next = rows[rows.indexOf(row) + (ev.key === "ArrowUp" ? -1 : 1)];
    if (next) next.focus();
  } else if (ev.key === " ") {
    ev.preventDefault();
    const box = row.querySelector("input.file");
    if (box) box.click();
  } else if (ev.key === "Enter") {
    ev.preventDefault();
    openDetails(path);
  }
});
async function setFolderSelected(folder, on) {
  const gen = (folderGen.get(folder) || 0) + 1;
  folderGen.set(folder, gen);
  const q = params();
  if (folder) q.set("path", folder);
  q.set("paths_only", "1");
  const response = await fetch("/api/files?" + q.toString());
  const payload = await response.json();
  if (folderGen.get(folder) !== gen) return;
  (payload.files || []).forEach(file => {
    if (folderOf(file) !== folder) return;
    if (on) selected.set(file.path, Number(file.size) || 0);
    else selected.delete(file.path);
  });
  if (on) fullFolders.add(folder); else fullFolders.delete(folder);
  render();
}
async function load(reset) {
  if (reset) page = 0;
  const gen = ++loadGen;
  const q = params();
  q.set("limit", String(PAGE));
  q.set("offset", String(page * PAGE));
  q.set("sort", sortKey);
  q.set("order", sortDir);
  let payload = {};
  let response;
  try {
    response = await fetch("/api/files?" + q.toString());
    payload = await response.json();
  } catch (err) {
    if (gen !== loadGen) return;
    files = [];
    total = 0;
    emptyMessage = "Could not load files.";
    render();
    return;
  }
  if (gen !== loadGen) return;
  if (!response.ok) {
    files = [];
    total = 0;
    emptyMessage = payload.error || "Could not load files.";
    render();
    return;
  }
  total = Number(payload.total || 0);
  if (total && page * PAGE >= total) {
    page = Math.max(0, Math.ceil(total / PAGE) - 1);
    return load(false);
  }
  files = payload.files || [];
  document.getElementById("source").textContent = "Source (read-only): " + (payload.source || "");
  if (payload.no_scan) emptyMessage = "No scan in this folder yet. Start one on the Scan tab, or open the output folder of an earlier scan.";
  else if (!total && !(payload.lists && payload.lists.all)) emptyMessage = "No files yet. Start a scan, then review them here.";
  else if (!total) emptyMessage = "No files match these filters.";
  labelLists(payload.lists, payload.list_sizes);
  renderOwnerCounts(payload.owner_counts);
  renderCounts(payload.counts, payload.count_sizes);
  renderGroups(payload.groups, payload.group_sizes);
  showFolderBar(payload);
  render();
}
document.getElementById("apply").addEventListener("click", () => { remember(); load(true); });
document.getElementById("refresh").addEventListener("click", () => load(false));
document.getElementById("clear-filters").addEventListener("click", () => {
  ["verdict","owner","category","pool","path","ext","min","max","q"].forEach(id => { document.getElementById(id).value = ""; });
  groupFilter = "";
  load(true);
});
["list","verdict","owner","pool"].forEach(id => {
  document.getElementById(id).addEventListener("change", () => { if (id !== "pool") groupFilter = ""; if (id === "owner") remember(); load(true); });
});
["category","path","ext","min","max","q"].forEach(id => {
  document.getElementById(id).addEventListener("keydown", ev => {
    if (ev.key === "Enter") { ev.preventDefault(); document.getElementById("apply").click(); }
  });
});
document.getElementById("prev").addEventListener("click", () => { if (page > 0) { page -= 1; load(false); } });
document.getElementById("next").addEventListener("click", () => { if ((page + 1) * PAGE < total) { page += 1; load(false); } });
document.querySelectorAll("[data-sort]").forEach(btn => {
  btn.addEventListener("click", () => {
    const key = btn.dataset.sort;
    if (sortKey === key) sortDir = sortDir === "asc" ? "desc" : "asc";
    else { sortKey = key; sortDir = key === "size" ? "desc" : "asc"; }
    load(true);
  });
});
document.getElementById("all").addEventListener("click", async () => {
  const button = document.getElementById("all");
  button.disabled = true;
  try {
    const q = params();
    q.set("paths_only", "1");
    const response = await fetch("/api/files?" + q.toString());
    const payload = await response.json();
    if (!response.ok) {
      document.getElementById("log").textContent = payload.error || "Could not select files.";
      return;
    }
    (payload.files || []).forEach(file => selected.set(file.path, Number(file.size) || 0));
    render();
  } finally {
    button.disabled = false;
  }
});
document.getElementById("none").addEventListener("click", () => {
  document.querySelectorAll(".file, .folder").forEach(box => { box.checked = false; box.indeterminate = false; });
  selected.clear();
  fullFolders.clear();
  updateCount();
});
// The export card. Nothing is chosen for the owner: no option is checked when the page opens,
// and the choice is never remembered.
let exportSeen = "idle";
let exportFormatSeen = "";
let exportSizes = null;
let exportSample = null;
let exportTimer = 0;
function exportBusy() {
  return exportSeen === "running" || exportSeen === "stopping";
}
function exportChoice() {
  const picked = document.querySelector('input[name="export-select"]:checked');
  return picked ? picked.value : "";
}
function filesAndSize(count, bytes) {
  const n = Number(count) || 0;
  return n.toLocaleString() + (n === 1 ? " file · " : " files · ") + formatSize(bytes);
}
function exportReady() {
  const busy = exportBusy();
  let bytes = 0;
  selected.forEach(size => { bytes += Number(size) || 0; });
  const sizes = Object.assign({}, exportSizes, {paths: {files: selected.size, bytes: bytes}});
  document.querySelectorAll("[data-export-size]").forEach(el => {
    const item = sizes[el.dataset.exportSize];
    el.textContent = item ? "· " + filesAndSize(item.files, item.bytes) : "";
  });
  document.querySelectorAll('input[name="export-select"]').forEach(box => { box.disabled = busy; });
  const archive = document.getElementById("export-format").value === "7z";
  document.getElementById("export-format").disabled = busy;
  document.getElementById("dest").disabled = busy;
  document.getElementById("export-level").disabled = busy || !archive;
  document.getElementById("export-volume").disabled = busy || !archive;
  const browse = document.querySelector('.browse[data-target="dest"]');
  if (browse) browse.disabled = busy;
  const choice = exportChoice();
  const ready = choice && document.getElementById("dest").value.trim() && (choice !== "paths" || selected.size > 0);
  document.getElementById("export-start").disabled = busy || !ready;
  document.getElementById("export-stop").disabled = exportSeen !== "running";
}
async function loadExportSummary() {
  try {
    const response = await fetch("/api/export/summary");
    exportSizes = response.ok ? await response.json() : null;
  } catch (err) {
    exportSizes = null;
  }
  exportReady();
}
function sizePair(done, total) {
  // "1.2/48.0 GB": both numbers in the unit of the total.
  const units = ["B", "KB", "MB", "GB", "TB"];
  let scale = 1;
  let index = 0;
  while (total / scale >= 1024 && index < units.length - 1) { scale *= 1024; index += 1; }
  const digits = index ? 1 : 0;
  return (done / scale).toFixed(digits) + "/" + (total / scale).toFixed(digits) + " " + units[index];
}
function exportEta(sec) {
  if (sec < 60) return "ETA " + Math.max(1, Math.round(sec)) + " s";
  const minutes = Math.round(sec / 60);
  return "ETA " + (minutes < 60 ? minutes + " min" : Math.floor(minutes / 60) + " h " + (minutes % 60) + " min");
}
function renderExport(status) {
  const state = status.state || "idle";
  exportSeen = state;
  exportFormatSeen = status.format || "";
  const filesDone = Number(status.files_done) || 0;
  const filesTotal = Number(status.files_total) || 0;
  const bytesDone = Number(status.bytes_done) || 0;
  const bytesTotal = Number(status.bytes_total) || 0;
  let eta = "";
  if (state === "running") {
    // The byte rate this page has seen since the export started or the page opened.
    const now = Date.now();
    if (!exportSample) exportSample = {t: now, bytes: bytesDone};
    const seconds = (now - exportSample.t) / 1000;
    const rate = seconds >= 3 ? (bytesDone - exportSample.bytes) / seconds : 0;
    if (rate > 0 && bytesTotal > bytesDone) eta = exportEta((bytesTotal - bytesDone) / rate);
  } else {
    exportSample = null;
  }
  const share = bytesTotal > 0 ? bytesDone / bytesTotal : (filesTotal > 0 ? filesDone / filesTotal : (state === "finished" ? 1 : 0));
  const pct = Math.round(100 * Math.max(0, Math.min(1, share)));
  const bar = document.getElementById("export-bar");
  bar.hidden = state === "idle";
  bar.firstElementChild.style.width = pct + "%";
  bar.setAttribute("aria-valuenow", String(pct));
  const parts = [];
  if (state !== "idle") parts.push(filesDone.toLocaleString() + "/" + filesTotal.toLocaleString() + " files", sizePair(bytesDone, bytesTotal));
  if (eta) parts.push(eta);
  if (state === "stopping") parts.push("stopping");
  setText("export-progress", parts.join(" · "));
  setText("export-current", exportBusy() && status.current ? "Now: " + status.current : "");
  renderExportResult(status);
  exportReady();
}
function renderExportResult(status) {
  // textContent only: file names and errors come from the scanned disk.
  const host = document.getElementById("export-result");
  const state = status.state || "idle";
  const failures = status.failures || [];
  const key = JSON.stringify([state, status.format, status.copied, status.skipped, status.failed, status.changed, status.archive, status.error, failures.length]);
  if (host.dataset.key === key) return;
  host.dataset.key = key;
  host.textContent = "";
  const line = text => {
    const p = document.createElement("p");
    p.className = "message";
    p.textContent = text;
    host.appendChild(p);
  };
  const ended = state === "finished" || state === "stopped" || state === "failed";
  const archive = status.format === "7z";
  if (ended || (state !== "idle" && !archive)) {
    const count = (word, n) => word + " " + (Number(n) || 0).toLocaleString();
    const counts = archive
      ? [count("archived", status.copied), count("changed", status.changed), count("failed", status.failed)]
      : [count("copied", status.copied), count("skipped", status.skipped), count("failed", status.failed)];
    line(({finished: "Finished: ", stopped: "Stopped: ", failed: "Failed: "}[state] || "") + counts.join(" · "));
  }
  const where = archive ? status.archive : status.destination;
  if (ended && where) line((archive ? "Archive: " : "Folder: ") + where);
  if (status.error) line(status.error);
  if (failures.length) {
    const list = document.createElement("ul");
    failures.forEach(item => {
      const li = document.createElement("li");
      li.textContent = (item.rel_path || "") + (item.error ? " — " + item.error : "");
      list.appendChild(li);
    });
    host.appendChild(list);
    if ((Number(status.failed) || 0) + (Number(status.changed) || 0) > failures.length) {
      line("Only the first " + failures.length + " are listed; the CSV at the destination lists every file.");
    }
  }
}
async function refreshExport() {
  // Every second while an export runs, and once when the page opens: an export outlives the page.
  clearTimeout(exportTimer);
  try {
    const response = await fetch("/api/export/status");
    if (response.ok) renderExport(await response.json());
  } catch (err) {
    setText("export-progress", "Lost contact with the local page.");
  }
  if (exportBusy()) exportTimer = setTimeout(refreshExport, 1000);
}
document.getElementById("export-start").addEventListener("click", async () => {
  const choice = exportChoice();
  const destination = document.getElementById("dest").value.trim();
  if (!choice || !destination) return;
  const format = document.getElementById("export-format").value;
  const body = {select: choice, format: format, destination: destination};
  if (choice === "paths") body.paths = Array.from(selected.keys());
  if (format === "7z") {
    body.level = document.getElementById("export-level").value;
    body.volume_size = document.getElementById("export-volume").value.trim() || null;
  }
  remember();
  document.getElementById("export-start").disabled = true;
  setText("export-message", "Checking the files and the free space...");
  let response;
  try {
    response = await fetch("/api/export/start", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
  } catch (err) {
    setText("export-message", "The page could not reach the local server.");
    exportReady();
    return;
  }
  if (!response.ok) {
    let text = "";
    try { text = await response.text(); } catch (err) { text = ""; }
    setText("export-message", text || "The export did not start (" + response.status + ").");
    exportReady();
    if (response.status === 409) refreshExport();  // an export started from another tab shows up here
    return;
  }
  setText("export-message", "");
  exportSample = null;
  renderExport(await response.json());
  refreshExport();
});
document.getElementById("export-stop").addEventListener("click", async () => {
  const question = exportFormatSeen === "7z"
    ? "Stop the export? The unfinished archive is deleted."
    : "Stop the export after the file in progress? Starting it again skips the files already copied.";
  if (!window.confirm(question)) return;
  document.getElementById("export-stop").disabled = true;
  try {
    const response = await fetch("/api/export/stop", {method: "POST", headers: {"Content-Type": "application/json"}, body: "{}"});
    if (response.ok) renderExport(await response.json());
  } catch (err) {
    setText("export-message", "The page could not reach the local server.");
  }
  refreshExport();
});
document.querySelectorAll('input[name="export-select"]').forEach(box => box.addEventListener("change", exportReady));
document.getElementById("export-format").addEventListener("change", () => { exportReady(); remember(); });
document.getElementById("export-level").addEventListener("change", remember);
document.getElementById("export-volume").addEventListener("change", remember);
document.getElementById("dest").addEventListener("input", exportReady);
document.getElementById("browse").addEventListener("close", exportReady);
refreshExport();
loadExportSummary();

document.getElementById("rebuild-reports").addEventListener("click", async (ev) => {
  const status = document.getElementById("reports-status");
  ev.target.disabled = true;
  status.textContent = "Rebuilding...";
  try {
    const response = await fetch("/api/reports", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: "{}",
    });
    if (response.ok) {
      status.textContent = "Reports rewritten with your marks.";
    } else {
      let message = "";
      try { message = (await response.json()).error || ""; } catch (err) { message = ""; }
      status.textContent = message || "The reports were not rebuilt (" + response.status + ").";
    }
  } catch (err) {
    status.textContent = "The reports were not rebuilt.";
  } finally {
    ev.target.disabled = false;
  }
});

// Folder view. underFolder is the folder both views show: the file table lists every file below it, and the
// folder table totals each child folder under the same filters, so its rows add up to the listed total.
const FOLDER_ROWS = 1000;
let underFolder = "";
let foldersOpen = false;
let folderViewGen = 0;
function setUnder(folder) {
  underFolder = folder || "";
  remember();
  load(true);
}
function showFolderBar(payload) {
  const crumbs = document.getElementById("under-crumbs");
  crumbs.innerHTML = "";
  const parts = underFolder ? underFolder.split("/") : [];
  ["Root"].concat(parts).forEach((name, index) => {
    if (index) crumbs.appendChild(document.createTextNode(" / "));
    const crumb = document.createElement(index < parts.length ? "button" : "strong");
    crumb.textContent = name;
    if (index < parts.length) {
      crumb.type = "button";
      crumb.className = "link";
      crumb.addEventListener("click", () => setUnder(parts.slice(0, index).join("/")));
    }
    crumbs.appendChild(crumb);
  });
  setText("under-total", fileCount(payload.total) + " · " + formatSize(payload.total_size));
  if (foldersOpen) loadFolders();
}
function showFolders(open) {
  foldersOpen = open;
  document.getElementById("folders-view").hidden = !open;
  document.querySelector("#panel-review .table-wrap").hidden = open;
  const toggle = document.getElementById("folders-toggle");
  toggle.textContent = open ? "Show files here" : "Folders";
  toggle.title = open ? "List the files below this folder" : "Show the size of each folder here";
  if (open) loadFolders();
}
async function loadFolders() {
  const gen = ++folderViewGen;
  const q = params();
  q.set("parent", underFolder);
  let view = null;
  try {
    const response = await fetch("/api/folders?" + q.toString());
    if (response.ok) view = await response.json();
  } catch (err) {
    view = null;
  }
  if (gen === folderViewGen) renderFolders(view);
}
function folderCell(content) {
  const td = document.createElement("td");
  if (content instanceof Node) td.appendChild(content);
  else td.textContent = content;
  return td;
}
function renderFolders(view) {
  const body = document.getElementById("folder-rows");
  body.innerHTML = "";
  const note = text => {
    const td = folderCell(text);
    td.colSpan = 8;
    td.className = "empty";
    const tr = document.createElement("tr");
    tr.appendChild(td);
    body.appendChild(tr);
  };
  if (!view) { note("Could not load the folders."); return; }
  if (view.no_scan) { note("No scan in this folder yet."); return; }
  const folders = view.folders || [];
  const here = view.here || {files: 0, size: 0};
  if (here.files) body.appendChild(folderRow({name: "(files directly here)", files: here.files, size: here.size}));
  folders.slice(0, FOLDER_ROWS).forEach(row => body.appendChild(folderRow(row)));
  if (folders.length > FOLDER_ROWS) note("Showing the " + FOLDER_ROWS.toLocaleString() + " largest of " + folders.length.toLocaleString() + " folders.");
  if (!folders.length && !here.files) note("No files match these filters here.");
}
function folderRow(row) {
  // The row without a path holds the files directly here: nothing to open, and a mark by folder would reach below.
  const count = n => n ? Number(n).toLocaleString() : "";
  const counts = row.counts || {};
  const marks = row.owner_counts || {};
  let name = row.name;
  const actions = document.createElement("span");
  if (row.path) {
    name = document.createElement("button");
    name.type = "button";
    name.className = "link";
    name.textContent = row.name;
    name.title = "Open this folder";
    name.addEventListener("click", () => setUnder(row.path));
    [["Keep", "keep"], ["Not needed", "discard"], ["Clear", null]].forEach(([label, decision]) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = label;
      btn.addEventListener("click", () => markFolder(row.path, decision, btn));
      actions.appendChild(btn);
    });
  }
  const marked = [marks.keep ? "keep " + count(marks.keep) : "", marks.discard ? "not needed " + count(marks.discard) : ""];
  const tr = document.createElement("tr");
  [name, count(row.files), formatSize(row.size), count(counts.KEEP), count(counts.REVIEW), count(counts.DELETE),
    marked.filter(Boolean).join(" · "), actions].forEach(cell => tr.appendChild(folderCell(cell)));
  return tr;
}
async function markFolder(folder, decision, button) {
  // The files the row counts: the current filters below this folder, gathered across pages like "Select all filtered".
  const label = decision === "keep" ? "keep" : decision === "discard" ? "not needed" : "";
  button.disabled = true;
  try {
    const q = params();
    q.set("under", folder);
    q.set("paths_only", "1");
    const response = await fetch("/api/files?" + q.toString());
    const payload = await response.json();
    const paths = (payload.files || []).map(file => file.path);
    if (!paths.length) { setText("folder-note", "No listed files in " + folder + "."); return; }
    const question = label
      ? "Mark " + fileCount(paths.length) + " in " + folder + " as " + label + "? Any earlier mark is replaced."
      : "Clear the marks on " + fileCount(paths.length) + " in " + folder + "?";
    if (!window.confirm(question)) return;
    const posted = await fetch("/api/decide", {method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify({paths, decision})});
    if (!posted.ok) { setText("folder-note", (await posted.text()) || "The marks were not saved."); return; }
    const changed = fileCount((await posted.json()).changed);
    setText("folder-note", (label ? "Marked " + changed + " as " + label : "Cleared the marks on " + changed) + " in " + folder + ".");
    load(false);
    loadExportSummary();
  } catch (err) {
    setText("folder-note", "The page could not reach the local server.");
  } finally {
    button.disabled = false;
  }
}
document.getElementById("folders-toggle").addEventListener("click", () => showFolders(!foldersOpen));

function scanSettings() {
  const temperature = document.getElementById("scan-temperature").value;
  const temperaturePass2 = document.getElementById("scan-temperature-pass2").value;
  return {
    source: document.getElementById("scan-source").value,
    output: document.getElementById("scan-output").value,
    sha256: document.getElementById("scan-sha256").value,
    resume: document.getElementById("scan-resume").checked,
    no_ai: document.getElementById("scan-no-ai").checked,
    base_url: document.getElementById("scan-base-url").value,
    model: document.getElementById("scan-model").value,
    model_pass2: document.getElementById("scan-model-pass2").value,
    api_key: document.getElementById("scan-api-key").value,
    batch_size: Number(document.getElementById("scan-batch-size").value),
    timeout: Number(document.getElementById("scan-timeout").value),
    temperature: temperature === "" ? null : Number(temperature),
    temperature_pass2: temperaturePass2 === "" ? null : Number(temperaturePass2),
    parallel_requests: Number(document.getElementById("scan-parallel-requests").value || 1)
  };
}
function applySettings(settings) {
  // Sets only the keys present, so command-line values leave the other remembered fields alone.
  if (!settings) return;
  const fields = {source:"scan-source", sha256:"scan-sha256", base_url:"scan-base-url", model:"scan-model", model_pass2:"scan-model-pass2", batch_size:"scan-batch-size", timeout:"scan-timeout", temperature:"scan-temperature", temperature_pass2:"scan-temperature-pass2", parallel_requests:"scan-parallel-requests"};
  Object.keys(fields).forEach(key => {
    if (key in settings) document.getElementById(fields[key]).value = settings[key] == null ? "" : settings[key];
  });
  if ("resume" in settings) document.getElementById("scan-resume").checked = !!settings.resume;
  if ("no_ai" in settings) document.getElementById("scan-no-ai").checked = !!settings.no_ai;
}
function setText(id, value) {
  const el = document.getElementById(id);
  const next = value == null ? "" : String(value);
  if (el.textContent !== next) el.textContent = next;
}
function renderPhases(current) {
  const host = document.getElementById("phases");
  if (host.dataset.current === String(current || "")) return;
  host.dataset.current = String(current || "");
  host.innerHTML = "";
  Object.keys(phaseNames).forEach(key => {
    const span = document.createElement("span");
    span.className = key === current ? "phase on" : "phase";
    span.textContent = phaseNames[key];
    host.appendChild(span);
  });
}
function renderScanProgress(state, payload) {
  const bar = document.getElementById("scan-bar");
  const wrap = document.getElementById("scan-bar-wrap");
  const active = state === "running" || state === "paused";
  const total = Number(payload.phase_total || 0);
  const done = Number(payload.phase_done || 0);
  if (active && total > 0) {
    const pct = Math.max(0, Math.min(100, Math.round((done / total) * 100)));
    bar.classList.remove("busy");
    bar.style.width = pct + "%";
    wrap.setAttribute("aria-valuenow", String(pct));
  } else if (active) {
    bar.classList.add("busy");
    bar.style.width = "";
    wrap.removeAttribute("aria-valuenow");
  } else if (state === "finished") {
    bar.classList.remove("busy");
    bar.style.width = "100%";
    wrap.setAttribute("aria-valuenow", "100");
  } else if (state === "idle" || state === "failed") {
    bar.classList.remove("busy");
    bar.style.width = "0";
    wrap.removeAttribute("aria-valuenow");
  } else {
    bar.classList.remove("busy");
    wrap.removeAttribute("aria-valuenow");
  }
}
function syncLocked(active) {
  document.getElementById("scan-start").disabled = active;
  document.getElementById("scan-pause").disabled = document.getElementById("scan-state").textContent !== "running";
  document.getElementById("scan-continue").disabled = document.getElementById("scan-state").textContent !== "paused";
  document.getElementById("scan-stop").disabled = !active;
  scanInputs.forEach(id => { document.getElementById(id).disabled = active; });
  const aiOff = document.getElementById("scan-no-ai").checked;
  ["scan-base-url","scan-model","scan-model-pass2","scan-api-key","scan-batch-size","scan-timeout","scan-temperature","scan-temperature-pass2","scan-parallel-requests","scan-load-models","scan-check"].forEach(id => {
    document.getElementById(id).disabled = active || aiOff;
  });
  document.getElementById("ai-note").hidden = !aiOff;
  document.querySelectorAll(".browse").forEach(btn => {
    const target = document.getElementById(btn.dataset.target);
    if (target) btn.disabled = target.disabled;
  });
}
async function postScan(path, body) {
  try {
    const response = await fetch(path, {method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify(body || {})});
    let payload = {};
    try { payload = await response.json(); } catch (err) { payload = {}; }
    if (!response.ok) setText("scan-message", payload.error || "Request failed");
    else {
      setText("scan-message", "");
      if (path.endsWith("/start")) document.getElementById("scan-api-key").value = "";
    }
  } catch (err) {
    setText("scan-message", "The page could not reach the local server.");
  }
  await refreshScan();
}
let phaseSample = null;
function etaClock(sec) {
  const minutes = Math.floor(sec / 60);
  return String(minutes).padStart(2, "0") + ":" + String(sec % 60).padStart(2, "0");
}
async function refreshScan() {
  const response = await fetch("/api/scan");
  const payload = await response.json();
  const state = payload.state || "idle";
  const pill = document.getElementById("scan-state");
  if (pill.textContent !== state) pill.textContent = state;
  pill.className = "pill " + state;
  setText("scan-phase", phaseNames[payload.phase] || payload.phase || "—");
  setText("scan-files", String(payload.files_processed ?? 0));
  setText("scan-total", payload.files_total ? " / " + payload.files_total : "");
  setText("scan-errors", String(payload.errors ?? 0));
  renderScanProgress(state, payload);
  setText("scan-current", payload.current_path ? ("Current file: " + payload.current_path) : "");
  if (payload.error) setText("scan-message", payload.error);
  const list = document.getElementById("scan-error-list");
  const errKey = JSON.stringify(payload.error_samples || []);
  if (list.dataset.key !== errKey) {
    list.dataset.key = errKey;
    list.innerHTML = "";
    (payload.error_samples || []).forEach(item => {
      const li = document.createElement("li");
      li.textContent = (item.error || "") + " — " + (item.path || "");
      list.appendChild(li);
    });
  }
  renderPhases(payload.phase);
  const now = Date.now();
  if (state === "running" || state === "paused") { if (!runSince) runSince = now; }
  else { runSince = 0; rateSample = null; phaseSample = null; }
  let rate = 0;
  if (state === "running") {
    if (!rateSample) rateSample = {t: now, n: payload.files_processed || 0, rate: 0};
    const dt = (now - rateSample.t) / 1000;
    if (dt >= 2) {
      rateSample.rate = Math.max(0, ((payload.files_processed || 0) - rateSample.n) / dt);
      rateSample.t = now;
      rateSample.n = payload.files_processed || 0;
    }
    rate = rateSample.rate;
  }
  // ETA: the phase's own count, sampled at least 10 s apart, so a phase change starts a new sample.
  let eta = "";
  const left = Number(payload.phase_total || 0) - Number(payload.phase_done || 0);
  if (state === "running") {
    if (!phaseSample || phaseSample.phase !== payload.phase) phaseSample = {phase: payload.phase, t: now, n: payload.phase_done || 0, rate: 0};
    const pdt = (now - phaseSample.t) / 1000;
    if (pdt >= 10) {
      phaseSample.rate = Math.max(0, ((payload.phase_done || 0) - phaseSample.n) / pdt);
      phaseSample.t = now;
      phaseSample.n = payload.phase_done || 0;
    }
    if (phaseSample.rate > 0 && left > 0) eta = "ETA " + etaClock(Math.round(left / phaseSample.rate));
  }
  const elapsed = runSince ? Math.round((now - runSince) / 1000) : 0;
  const pace = [];
  if (state === "running" && rate > 0) pace.push(rate.toFixed(1) + " files/s");
  if (eta) pace.push(eta);
  if (elapsed) pace.push(formatElapsed(elapsed));
  setText("scan-pace", pace.join(" · "));
  const pctTotal = Number(payload.phase_total || 0);
  const pctText = pctTotal > 0 ? Math.round(Math.min(1, Number(payload.phase_done || 0) / pctTotal) * 100) + "% " : "";
  if (state === "running" || state === "paused") document.title = pctText + (phaseNames[payload.phase] || payload.phase || "Scan") + " — Partition Auditor";
  else if (state === "finished") document.title = "Done — Partition Auditor";
  else if (state === "stopped" || state === "failed") document.title = "Stopped — Partition Auditor";
  else document.title = "Partition Auditor";
  const active = state === "running" || state === "paused";
  if (!scanFormReady) {
    if (payload.output) document.getElementById("scan-output").value = payload.output;
    if (payload.source) document.getElementById("scan-source").value = payload.source;
    // A running scan shows its own settings; otherwise command-line values override the remembered ones.
    applySettings(active ? payload.settings : payload.preset);
    if (payload.preset_api_key) document.getElementById("scan-api-key").placeholder = "from the command line";
    scanFormReady = true;
    if (!tabChosen) showTab((state === "finished" || state === "stopped") ? "review" : "scan");
  }
  syncLocked(active);
  document.getElementById("scan-done").hidden = !(state === "finished" || state === "stopped");
  if ((scanSeen === "running" || scanSeen === "paused") && !active) { load(true); loadExportSummary(); }
  scanSeen = state;
}
const modelCheckBody = () => {
  const body = scanSettings();
  return {base_url: body.base_url, model: body.model, model_pass2: body.model_pass2, api_key: body.api_key,
    timeout: body.timeout, temperature: body.temperature, temperature_pass2: body.temperature_pass2};
};
async function modelRequest(path, button, working) {
  button.disabled = true;
  setText("model-check", working);
  try {
    const response = await fetch(path, {method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify(modelCheckBody())});
    let payload = {};
    try { payload = await response.json(); } catch (err) { payload = {}; }
    return {ok: response.ok, payload};
  } catch (err) {
    return {ok: false, payload: {error: "The page could not reach the local server."}};
  } finally {
    button.disabled = document.getElementById("scan-start").disabled;
  }
}
document.getElementById("scan-load-models").addEventListener("click", async ev => {
  const result = await modelRequest("/api/models", ev.target, "Loading models...");
  if (!result.ok) { setText("model-check", result.payload.error || "Could not load the models."); return; }
  const list = document.getElementById("model-ids");
  list.innerHTML = "";
  (result.payload.models || []).forEach(id => {
    const option = document.createElement("option");
    option.value = id;
    list.appendChild(option);
  });
  setText("model-check", (result.payload.models || []).length + " models loaded.");
});
document.getElementById("scan-check").addEventListener("click", async ev => {
  const result = await modelRequest("/api/models/check", ev.target, "Checking...");
  if (!result.ok) setText("model-check", result.payload.error || "The check failed.");
  else setText("model-check", result.payload.ok ? "The models answered the test request." : (result.payload.error || "The check failed."));
});
document.getElementById("tab-scan").addEventListener("click", () => { tabChosen = true; showTab("scan"); });
document.getElementById("tab-review").addEventListener("click", () => { tabChosen = true; showTab("review"); });
document.getElementById("tab-help").addEventListener("click", () => { tabChosen = true; showTab("help"); });
document.getElementById("goto-review").addEventListener("click", () => { tabChosen = true; showTab("review"); load(false); });
document.getElementById("scan-start").addEventListener("click", () => {
  document.getElementById("scan-start").disabled = true;
  remember();
  postScan("/api/scan/start", scanSettings());
});
document.getElementById("scan-pause").addEventListener("click", () => postScan("/api/scan/pause", {}));
document.getElementById("scan-continue").addEventListener("click", () => postScan("/api/scan/continue", {}));
document.getElementById("scan-stop").addEventListener("click", () => {
  if (!window.confirm("Stop the scan? Files already saved stay consistent, and a later scan can resume.")) return;
  postScan("/api/scan/stop", {});
});
document.getElementById("scan-no-ai").addEventListener("change", () => { syncLocked(document.getElementById("scan-start").disabled); remember(); });
document.querySelectorAll(".browse").forEach(btn => {
  btn.addEventListener("click", () => {
    browseTarget = btn.dataset.target;
    const current = document.getElementById(browseTarget).value.trim();
    document.getElementById("browse-jump").value = current;
    document.getElementById("browse").showModal();
    loadBrowse(current);
  });
});
async function loadBrowse(path) {
  const q = new URLSearchParams();
  if (path) q.set("path", path);
  const response = await fetch("/api/browse?" + q.toString());
  let payload = {};
  try { payload = await response.json(); } catch (err) { payload = {}; }
  const list = document.getElementById("browse-list");
  list.innerHTML = "";
  if (!response.ok) {
    document.getElementById("browse-path").textContent = payload.error || "Cannot open that folder";
    document.getElementById("browse-use").disabled = true;
    return;
  }
  browsePath = payload.path || "";
  browseParent = payload.parent;
  document.getElementById("browse-path").textContent = browsePath || "This computer";
  document.getElementById("browse-up").disabled = !browsePath;
  document.getElementById("browse-use").disabled = !browsePath;
  (payload.dirs || []).forEach(dir => {
    const li = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = dir.name;
    button.addEventListener("click", () => loadBrowse(dir.path));
    li.appendChild(button);
    list.appendChild(li);
  });
  if (!payload.dirs || !payload.dirs.length) {
    const li = document.createElement("li");
    li.textContent = payload.error || "No subfolders.";
    list.appendChild(li);
  }
  if (payload.truncated) {
    const li = document.createElement("li");
    li.textContent = "Showing the first 400 folders.";
    list.appendChild(li);
  }
}
document.getElementById("browse-up").addEventListener("click", () => loadBrowse(browseParent || ""));
document.getElementById("browse-drives").addEventListener("click", () => loadBrowse(""));
document.getElementById("browse-use").addEventListener("click", () => {
  if (browseTarget && browsePath) {
    document.getElementById(browseTarget).value = browsePath;
    remember();
  }
  document.getElementById("browse").close();
});
document.getElementById("browse-jump").addEventListener("keydown", ev => {
  if (ev.key === "Enter") { ev.preventDefault(); loadBrowse(ev.target.value.trim()); }
});
let detailsPath = "";
function detailsRows(pairs) {
  const dl = document.createElement("dl");
  pairs.forEach(([label, value]) => {
    if (value === null || value === undefined || value === "") return;
    const dt = document.createElement("dt");
    dt.textContent = label;
    const dd = document.createElement("dd");
    dd.textContent = Array.isArray(value) ? value.join("; ") : typeof value === "object" ? JSON.stringify(value) : String(value);
    dl.appendChild(dt);
    dl.appendChild(dd);
  });
  return dl;
}
function detailsTime(seconds) {
  return seconds == null ? "" : new Date(seconds * 1000).toLocaleString();
}
function detailsSection(parent, title, content) {
  const head = document.createElement("h3");
  head.textContent = title;
  parent.appendChild(head);
  parent.appendChild(content);
}
function fillDetails(data) {
  const f = data.file;
  const ev = f.evidence || {};
  const body = document.getElementById("details-body");
  body.innerHTML = "";
  document.getElementById("details-title").textContent = f.name || f.path;
  detailsSection(body, "Where", detailsRows([
    ["Path", f.path], ["Size", f.size], ["Modified", detailsTime(f.mtime)], ["Created", detailsTime(f.ctime)],
    ["Accessed", detailsTime(f.atime)], ["Owner", f.owner_name || f.owner_sid], ["Attributes", f.attributes],
    ["Downloaded from", f.zone_host],
  ]));
  const what = document.createElement("div");
  what.appendChild(detailsRows([
    ["Content type", f.magic_type], ["Extension", f.ext], ["Extension mismatch", f.ext_mismatch ? "yes" : ""],
    ["Extraction", f.extraction_status], ["Language", f.language], ["Summary", f.summary],
  ]));
  if (f.content_sample) {
    const pre = document.createElement("pre");
    pre.textContent = f.content_sample;
    what.appendChild(pre);
  }
  detailsSection(body, "What", what);
  detailsSection(body, "Why", detailsRows([
    ["List", f.list_], ["Verdict", f.verdict], ["Category", f.category], ["Subcategory", f.subcategory],
    ["Pool", f.pool], ["Confidence", f.confidence], ["Reasons", f.reasons],
  ]));
  const model = document.createElement("div");
  const ai = f.ai || null;
  const result = ai && ai.result ? ai.result : {};
  model.appendChild(detailsRows([
    ["Pass", ai && ai.pass], ["Model", ai && ai.model], ["Verdict", result.verdict],
    ["Confidence", result.confidence], ["Category", result.category], ["Uncertainties", result.uncertainties],
    ["Error", ai && ai.error], ["Overridden", ai && ai.overridden], ["Folder role", ev.folder_role],
  ]));
  detailsSection(body, "Model", model);
  const copies = detailsRows([["Duplicate of", f.dup_of]].concat(
    Object.keys(ev).filter(k => /^archive_(?!sizes|crcs)|kept|copy/i.test(k)).map(k => [k, typeof ev[k] === "object" ? JSON.stringify(ev[k]) : ev[k]])
  ));
  detailsSection(body, "Copies", copies);
  const rest = Object.keys(ev).filter(k => !/^archive_|kept|copy|^folder_role$/i.test(k));
  if (rest.length) {
    const box = document.createElement("details");
    const sum = document.createElement("summary");
    sum.textContent = "Other evidence";
    const pre = document.createElement("pre");
    pre.textContent = JSON.stringify(Object.fromEntries(rest.map(k => [k, ev[k]])), null, 2);
    box.appendChild(sum);
    box.appendChild(pre);
    body.appendChild(box);
  }
  const owner = document.getElementById("details-owner");
  owner.innerHTML = "";
  if (data.owner) {
    owner.appendChild(detailsRows([["Decision", data.owner.decision], ["Note", data.owner.note]]));
  } else {
    owner.textContent = "No decision yet.";
  }
}
async function openDetails(path) {
  detailsPath = path;
  const response = await fetch("/api/file?path=" + encodeURIComponent(path));
  if (!response.ok) return;
  fillDetails(await response.json());
  fillOwnerActions(path);
  const dialog = document.getElementById("details");
  if (!dialog.open) dialog.showModal();
}
document.getElementById("details-copy").addEventListener("click", () => {
  if (navigator.clipboard) navigator.clipboard.writeText(detailsPath);
});
function schedulePoll() {
  const state = document.getElementById("scan-state").textContent;
  const wait = (state === "running" || state === "paused") ? 500 : 2000;
  setTimeout(async () => {
    try { await refreshScan(); } catch (err) { setText("scan-message", "Lost contact with the local page."); }
    schedulePoll();
  }, wait);
}
restoreLocal();
showTab("scan");
syncLocked(false);
load(true);
refreshScan();
schedulePoll();
</script>
</body>
</html>
"""
_MAX_BODY = 64 * 1024 * 1024  # a long list of paths to export fits; a hostile page cannot fill the memory


def _model_number(body: dict, key: str, default: float | None, low: float, high: float) -> float | None:
    value = body.get(key)
    if value is None or value == "":
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
        raise ScanRequestError(f"{key} must be a number from {low:g} to {high:g}")
    return float(value)


def _export_settings(body: dict) -> ExportSettings:
    """The export card's fields. Only the types are checked here; ExportJob.start checks the values."""
    text = {}
    for key in ("select", "format", "destination", "level", "volume_size"):
        value = body.get(key)
        if value is not None and not isinstance(value, str):
            raise ExportRequestError(f"{key} must be text")
        text[key] = (value or "").strip()
    paths = body.get("paths")
    if paths is not None and not (isinstance(paths, list) and all(isinstance(item, str) for item in paths)):
        raise ExportRequestError("paths must be a list of file paths")
    if text["select"] == "paths" and not paths:
        raise ExportRequestError("select at least one file")
    return ExportSettings(
        select=text["select"] or None,
        paths=paths,
        format=text["format"] or "folder",
        destination=text["destination"],
        level=text["level"] or "fast",
        volume_size=text["volume_size"] or None,
    )


class AuditHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def do_GET(self) -> None:
        if self._refused():
            return
        parsed = urlparse(self.path)
        if parsed.path == "/":
            body = _PAGE.encode("utf-8")
            self._send(200, "text/html; charset=utf-8", body)
            return
        if parsed.path == "/api/scan":
            status = {
                **self.server.scan_session.status(self.server.audit_out),
                "preset": self.server.preset,
                "preset_api_key": self.server.preset_api_key,
            }
            payload = json.dumps(status, ensure_ascii=False).encode("utf-8")
            self._send(200, "application/json; charset=utf-8", payload)
            return
        if parsed.path == "/api/export/status":
            self._send_json(200, self.server.export_job.status())
            return
        if parsed.path == "/api/export/summary":
            self._export_summary()
            return
        if parsed.path == "/api/files":
            payload = json.dumps(query_files(self.server.audit_out, parse_qs(parsed.query)), ensure_ascii=False).encode(
                "utf-8"
            )
            self._send(200, "application/json; charset=utf-8", payload)
            return
        if parsed.path == "/api/file":
            self._file_details(parse_qs(parsed.query))
            return
        if parsed.path == "/api/folders":
            self._send_json(200, query_folders(self.server.audit_out, parse_qs(parsed.query)))
            return
        if parsed.path == "/api/browse":
            self._browse(parse_qs(parsed.query))
            return
        if parsed.path.startswith("/thumbnails/"):
            self._thumbnail(parsed.path[len("/thumbnails/") :])
            return
        self._send(404, "text/plain", b"not found")

    def do_POST(self) -> None:
        # Read the whole body before any answer: closing the socket on unread bytes resets it and the
        # reply is lost (WinError 10053).
        length = int(self.headers.get("Content-Length") or "0")
        if length > _MAX_BODY:
            self._send(413, "text/plain", b"request too large")
            return
        self._body = self.rfile.read(length) if length > 0 else b""
        if self._refused():
            return
        # A browser sends JSON to another site only after a CORS preflight, which this server never answers.
        if self.headers.get_content_type() != "application/json":
            self._send(415, "text/plain", b"expected Content-Type: application/json")
            return
        path = urlparse(self.path).path
        if path in {"/api/scan/start", "/api/scan/pause", "/api/scan/continue", "/api/scan/stop"}:
            self._scan(path.rsplit("/", 1)[-1])
            return
        if path == "/api/decide":
            self._decide()
            return
        if path in {"/api/models", "/api/models/check"}:
            self._models(path.endswith("/check"))
            return
        if path == "/api/reports":
            # The scan writes the same report files, so rebuilding waits until it ends.
            if self.server.scan_session.status(self.server.audit_out)["state"] in ("running", "paused"):
                self._send_json(409, {"error": "a scan is running; rebuild the reports after it ends"})
                return
            if not (Path(self.server.audit_out) / "database" / "file_audit.sqlite").is_file():
                self._send(404, "text/plain", b"no scan in the output folder")
                return
            rebuild_reports(self.server.audit_out)
            self._send_json(200, {"rebuilt": True})
            return
        if path in {"/api/export/start", "/api/export/stop"}:
            self._export(path.rsplit("/", 1)[-1])
            return
        self._send(404, "text/plain", b"not found")

    def _export(self, action: str) -> None:
        """Start or stop the one export. A refusal is text/plain, shown on the page as it is."""
        if action == "stop":
            self._send_json(200, self.server.export_job.stop())
            return
        try:
            settings = _export_settings(self._json_object())
            with self.server.job_lock:  # an export and a scan never run together
                status = self._start_export(settings)
        except ExportRequestError as exc:
            self._send(exc.status, "text/plain; charset=utf-8", str(exc).encode("utf-8"))
            return
        except (ValueError, OSError) as exc:  # bad JSON, a destination inside the source, a missing drive
            self._send(400, "text/plain; charset=utf-8", str(exc).encode("utf-8"))
            return
        self._send_json(200, status)

    def _start_export(self, settings: ExportSettings) -> dict:
        out = Path(self.server.audit_out)
        if self.server.scan_session.status(out)["state"] in ("running", "paused"):
            raise ExportRequestError("a scan is running; export after it ends", status=409)
        if not (out / "database" / "file_audit.sqlite").is_file():
            raise ExportRequestError("no scan in the output folder", status=404)  # never create an empty database
        return self.server.export_job.start(out, settings)

    def _export_summary(self) -> None:
        """Files and bytes behind each export choice, for the labels on the page."""
        out = Path(self.server.audit_out)
        if not (out / "database" / "file_audit.sqlite").is_file():
            self._send(404, "text/plain; charset=utf-8", b"no scan in the output folder")  # never create one
            return
        try:
            plans = {select: plan_export(out, select) for select in ("list1", "keep")}
        except ValueError as exc:  # a database without a source root
            self._send(404, "text/plain; charset=utf-8", str(exc).encode("utf-8"))
            return
        summary = {name: {"files": len(plan.files), "bytes": plan.total_bytes} for name, plan in plans.items()}
        self._send_json(200, summary)

    def _refused(self) -> bool:
        """Answer only the page itself; another site, or its DNS name rebound to 127.0.0.1, gets 403."""
        port = self.server.server_address[1]
        own = {f"127.0.0.1:{port}", f"localhost:{port}"}
        host = (self.headers.get("Host") or "").casefold()
        origin = (self.headers.get("Origin") or "").casefold()
        if host in own and (not origin or origin in {f"http://{name}" for name in own}):
            return False
        self._send(403, "text/plain", f"forbidden: open http://{BIND_HOST}:{port}/".encode())
        return True

    def _scan(self, action: str) -> None:
        try:
            if action == "start":
                settings = parse_scan_settings(self._json_object(), default_output=self.server.audit_out)
                with self.server.job_lock:  # an export and a scan never run together
                    if self.server.export_job.status()["state"] in ("running", "stopping"):
                        raise ScanRequestError("an export is running; scan after it ends", status=409)
                    payload = self.server.scan_session.start(settings)
                self.server.audit_out = Path(settings.output)
            elif action == "pause":
                payload = self.server.scan_session.pause()
            elif action == "continue":
                payload = self.server.scan_session.continue_scan()
            elif action == "stop":
                payload = self.server.scan_session.stop()
            else:
                self._send(404, "text/plain", b"not found")
                return
        except ScanRequestError as exc:
            body = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
            self._send(exc.status, "application/json; charset=utf-8", body)
            return
        self._send(200, "application/json; charset=utf-8", json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def _decide(self) -> None:
        """Set or clear the owner's decision: {"paths": [...], "decision": "keep" | "discard" | null, "note": "..."}."""
        try:
            body = self._json_object()
            paths, decision, note = body.get("paths"), body.get("decision"), body.get("note", "")
            if not isinstance(paths, list) or not all(isinstance(item, str) for item in paths):
                raise ScanRequestError("paths must be a list of file paths")
            if "decision" not in body or decision not in ("keep", "discard", None):
                raise ScanRequestError("decision must be 'keep', 'discard' or null")
            if not isinstance(note, str):
                raise ScanRequestError("note must be text")
        except ScanRequestError as exc:
            self._send(400, "text/plain", str(exc).encode("utf-8"))
            return
        database_path = Path(self.server.audit_out) / "database" / "file_audit.sqlite"
        if not database_path.is_file():
            self._send(404, "text/plain", b"no scan in the output folder")  # never create an empty database
            return
        paths = list(dict.fromkeys(paths))
        with Database(database_path) as database:
            changed = database.set_owner_decisions(paths, decision, note)
        body = json.dumps({"changed": changed, "ignored": len(paths) - changed}).encode("utf-8")
        self._send(200, "application/json; charset=utf-8", body)

    def _models(self, check: bool) -> None:
        """The model list, or the probe the scan runs first. The server's own key is used when the form has none."""
        try:
            body = self._json_object()
            config = config_from_rules(
                base_url=str(body.get("base_url") or "").strip() or None,
                api_key=resolve_api_key(str(body.get("api_key") or "").strip() or self.server.scan_session.api_key),
                model_pass1=str(body.get("model") or "").strip() or None,
                model_pass2=str(body.get("model_pass2") or "").strip() or None,
                timeout=_model_number(body, "timeout", 15, 0.1, 600),
                temperature=_model_number(body, "temperature", None, 0, 2),
                temperature_pass2=_model_number(body, "temperature_pass2", None, 0, 2),
            )
        except ScanRequestError as exc:
            self._send_json(exc.status, {"error": str(exc)})
            return
        try:
            if check:
                check_endpoint(config, attempts=1, client=UrllibChatClient(config))
                payload = {"ok": True}
            else:
                payload = {"models": list_models(config)}
        except LLMUnreachable as exc:
            if not check:
                self._send_json(502, {"error": str(exc) or "the endpoint did not answer"})
                return
            payload = {"ok": False, "error": str(exc)}
        self._send_json(200, payload)

    def _send_json(self, code: int, payload: dict) -> None:
        self._send(code, "application/json; charset=utf-8", json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def _json_object(self) -> dict:
        raw = self._body
        if not raw.strip():
            return {}
        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ScanRequestError("expected JSON") from exc
        if not isinstance(body, dict):
            raise ScanRequestError("expected a JSON object")
        return body

    def _browse(self, query: dict) -> None:
        try:
            payload = browse_dirs(_one(query, "path"))
        except ValueError as exc:
            body = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
            self._send(400, "application/json; charset=utf-8", body)
            return
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(200, "application/json; charset=utf-8", body)

    def _thumbnail(self, name: str) -> None:
        root = (Path(self.server.audit_out) / "thumbnails").resolve()
        candidate = (root / name).resolve()
        if candidate.parent != root or not candidate.is_file():
            self._send(404, "text/plain", b"not found")
            return
        data = candidate.read_bytes()
        kind = "image/png" if candidate.suffix.casefold() == ".png" else "image/jpeg"
        self._send(200, kind, data)

    def _file_details(self, query: dict[str, list[str]]) -> None:
        """Everything the database holds about one file; the scanned file itself is never opened."""
        path = (query.get("path") or [""])[0]
        db_path = Path(self.server.audit_out) / "database" / "file_audit.sqlite"
        if not path or not db_path.is_file():
            self._send(404, "text/plain", b"not found")
            return
        with Database(db_path) as db:
            rec = db.get_file(path)
            owner = db.owner_decisions().get(path) if rec else None
        if rec is None:
            self._send(404, "text/plain", b"not found")
            return
        payload = json.dumps({"file": dataclasses.asdict(rec), "owner": owner}, ensure_ascii=False)
        self._send(200, "application/json; charset=utf-8", payload.encode("utf-8"))

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def query_files(out: Path | str, query: dict[str, list[str]]) -> dict:
    """Filter, count and page in SQLite; only the rows on the page are decoded."""
    path = Path(out) / "database" / "file_audit.sqlite"
    offset = max(_int(_one(query, "offset")) or 0, 0)
    limit = _int(_one(query, "limit"))
    if limit is not None and limit < 0:
        limit = 0
    result = {
        "source": "",
        "files": [],
        "total": 0,
        "total_size": 0,
        "offset": offset,
        "limit": limit,
        "counts": {},
        "count_sizes": {},
        "groups": {},
        "group_sizes": {},
        "lists": {"1": 0, "2": 0, "3": 0, "near": 0, "all": 0},
        "list_sizes": {"1": 0, "2": 0, "3": 0, "near": 0, "all": 0},
        "owner_counts": {"keep": 0, "discard": 0, "review_unmarked": 0},
        "no_scan": not path.is_file(),
    }
    if result["no_scan"]:
        return result  # opening would leave an empty database in a folder that was never scanned
    database = Database(path)
    database.open()
    try:
        conn = database.conn
        _sql_functions(conn)
        result["source"] = database.get_meta("source_root") or ""
        _fill_page(conn, out, query, result)
    finally:
        database.close()
    return result


def _sql_functions(conn) -> None:
    conn.create_function("casefold", 1, _casefold, deterministic=True)
    conn.create_function("review_group", 3, _sql_review_group, deterministic=True)


_FILES = "coalesce(is_dir, 0) = 0"  # folders have rows in `files` too
_NEAR = "coalesce(json_extract(evidence, '$.near_threshold'), 0) != 0"
# ponytail: the group is worked out in Python for each REVIEW row on every request (about 1 s per 100k REVIEW
# files); store it at decide time if REVIEW lists grow past that.
_GROUP = (
    "CASE WHEN verdict = 'REVIEW' "
    "THEN review_group(subcategory, reasons, json_extract(ai, '$.result.verdict')) ELSE '' END"
)
_OWNED = "FROM files LEFT JOIN owner_decisions USING (path)"
_OWNER_STALE = "(decision IS NOT NULL AND (seen_size IS NOT size OR seen_mtime IS NOT mtime))"
_SORTS = {
    "size": "coalesce(size, 0)",
    "verdict": "casefold(coalesce(verdict, ''))",
    "category": "casefold(coalesce(category, ''))",
    "pool": "casefold(coalesce(pool, ''))",
    "name": "casefold(coalesce(name, ''))",
}


def _fill_page(conn, out: Path | str, query: dict[str, list[str]], result: dict) -> None:
    row = conn.execute(
        f"SELECT count(*), sum(list_ = '1'), sum(list_ = '2'), sum(list_ = '3'), sum({_NEAR}), sum(size), "
        "sum(CASE WHEN list_ = '1' THEN size END), sum(CASE WHEN list_ = '2' THEN size END), "
        f"sum(CASE WHEN list_ = '3' THEN size END), sum(CASE WHEN {_NEAR} THEN size END) FROM files WHERE {_FILES}"
    ).fetchone()
    lists = ("all", "1", "2", "3", "near")
    result["lists"] = dict(zip(lists, (value or 0 for value in row[:5]), strict=True))
    result["list_sizes"] = dict(zip(lists, (value or 0 for value in row[5:]), strict=True))
    # The owner marks count before the owner filter; the verdict and group chips count before theirs.
    where, params = _filters(query, skip=("owner", "verdict", "group"))
    joined = f"{_OWNED} WHERE {' AND '.join(where)}"
    marks = conn.execute(
        f"SELECT sum(decision = 'keep'), sum(decision = 'discard'), sum(verdict = 'REVIEW' AND decision IS NULL) {joined}",
        params,
    ).fetchone()
    result["owner_counts"] = {"keep": marks[0] or 0, "discard": marks[1] or 0, "review_unmarked": marks[2] or 0}
    where, params = _filters(query, skip=("verdict", "group"))
    verdict = _one(query, "verdict").casefold()
    group_filter = _one(query, "group")
    # One pass: verdict chips (before the verdict filter), group chips (before the group filter), total.
    for found, group, count, size in conn.execute(
        f"SELECT coalesce(verdict, ''), {_GROUP}, count(*), coalesce(sum(size), 0) {_OWNED} "
        f"WHERE {' AND '.join(where)} GROUP BY 1, 2",
        params,
    ):
        result["counts"][found] = result["counts"].get(found, 0) + count
        result["count_sizes"][found] = result["count_sizes"].get(found, 0) + size
        if verdict and found.casefold() != verdict:
            continue
        if group:
            result["groups"][group] = result["groups"].get(group, 0) + count
            result["group_sizes"][group] = result["group_sizes"].get(group, 0) + size
        if not group_filter or group == group_filter:
            result["total"] += count
            result["total_size"] += size
    where, params = _filters(query)
    order = _SORTS.get(_one(query, "sort"), "casefold(coalesce(rel_path, ''))")
    direction = "DESC" if _one(query, "order").casefold() == "desc" else "ASC"
    page = f"{_OWNED} WHERE {' AND '.join(where)} ORDER BY {order} {direction}, path LIMIT ? OFFSET ?"
    paging = [-1 if result["limit"] is None else result["limit"], result["offset"]]
    if _one(query, "paths_only").casefold() in {"1", "true", "yes"}:
        rows = conn.execute(f"SELECT path, rel_path, size {page}", params + paging)
        result["files"] = [{"path": p, "rel_path": rel, "size": size} for p, rel, size in rows]
        return
    rows = conn.execute(f"SELECT *, {_GROUP} AS grp, decision AS owner, {_OWNER_STALE} AS owner_stale {page}", params + paging)
    result["files"] = [
        _file_row(out, Database._from_row(row), row["grp"], row["owner"] or "", bool(row["owner_stale"])) for row in rows
    ]


def _filters(query: dict[str, list[str]], skip: tuple[str, ...] = ()) -> tuple[list[str], list]:
    """The WHERE clauses and their values for the filters of /api/files and /api/folders, except those in `skip`.

    The clauses read `files` joined with `owner_decisions` (_OWNED).
    """
    query = {key: value for key, value in query.items() if key not in skip}
    where, params = [_FILES], []

    def keep(clause: str, *values) -> None:
        where.append(clause)
        params.extend(values)

    which = _one(query, "list") or "1"
    if which == "near":
        keep(_NEAR)
    elif which != "all":
        keep("list_ = ?", which)
    if category := _one(query, "category").casefold():
        keep("instr(casefold(coalesce(category, '')), ?) > 0", category)
    if pool := _one(query, "pool").casefold():
        keep("casefold(coalesce(pool, '')) = ?", pool)
    if folder := _one(query, "path").casefold():
        keep("(instr(casefold(path), ?) > 0 OR instr(casefold(rel_path), ?) > 0)", folder, folder)
    if under := _one(query, "under").strip("/"):
        # Compared as text: LIKE would read the % and _ in a folder such as 50%_off as wildcards.
        keep("substr(rel_path, 1, ?) = ?", len(under) + 1, under + "/")
    if ext := _one(query, "ext").casefold().lstrip("."):
        keep("ext = ?", ext)
    if (minimum := _int(_one(query, "min"))) is not None:
        keep("size >= ?", minimum)
    if (maximum := _int(_one(query, "max"))) is not None:
        keep("size <= ?", maximum)
    if text := _one(query, "q").casefold():
        blob = "path || ' ' || rel_path || ' ' || name || ' ' || coalesce(summary, '') || ' ' || coalesce(content_sample, '')"
        keep(f"instr(casefold({blob}), ?) > 0", text)
    owner = _one(query, "owner").casefold()
    if owner in {"keep", "discard"}:
        keep("decision = ?", owner)
    elif owner == "none":
        keep("decision IS NULL")
    if verdict := _one(query, "verdict").casefold():
        keep("casefold(coalesce(verdict, '')) = ?", verdict)
    if group := _one(query, "group"):
        keep(f"({_GROUP}) = ?", group)
    return where, params


def query_folders(out: Path | str, query: dict[str, list[str]]) -> dict:
    """Totals per child folder of `parent` and for the files directly in it, under the /api/files filters."""
    path = Path(out) / "database" / "file_audit.sqlite"
    parent = _one(query, "parent").strip("/")
    result = {"parent": parent, "folders": [], "here": {"files": 0, "size": 0}, "no_scan": not path.is_file()}
    if result["no_scan"]:
        return result  # as in query_files: never leave an empty database behind
    prefix = parent + "/" if parent else ""
    where, params = _filters(query)
    if prefix:
        where.append("substr(rel_path, 1, ?) = ?")
        params += [len(prefix), prefix]
    rest = f"substr(rel_path, {len(prefix) + 1})"  # the path below `parent`; the start is a number from len()
    inside = f"{_OWNED} WHERE {' AND '.join(where)}"
    with Database(path) as database:
        _sql_functions(database.conn)
        rows = database.conn.execute(
            f"SELECT substr({rest}, 1, instr({rest}, '/') - 1) AS child, count(*), sum(size), "
            "sum(verdict = 'KEEP'), sum(verdict = 'REVIEW'), sum(verdict = 'DELETE'), "
            f"sum(decision = 'keep'), sum(decision = 'discard') {inside} AND instr({rest}, '/') > 0 "
            "GROUP BY child ORDER BY sum(size) DESC, child",
            params,
        ).fetchall()
        here = database.conn.execute(f"SELECT count(*), sum(size) {inside} AND instr({rest}, '/') = 0", params).fetchone()
    result["folders"] = [
        {
            "name": child,
            "path": prefix + child,
            "files": files,
            "size": size or 0,
            "counts": {"KEEP": kept or 0, "REVIEW": review or 0, "DELETE": delete or 0},
            "owner_counts": {"keep": marked or 0, "discard": discarded or 0},
        }
        for child, files, size, kept, review, delete, marked, discarded in rows
    ]
    result["here"] = {"files": here[0], "size": here[1] or 0}
    return result


def _file_row(out: Path | str, rec, group: str, owner: str = "", owner_stale: bool = False) -> dict:
    blocked = bool(_last_starting(rec.reasons or [], _BLOCKED))
    return {
        "path": rec.path,
        "rel_path": rec.rel_path,
        "name": rec.name,
        "ext": rec.ext,
        "size": rec.size,
        "verdict": rec.verdict,
        "category": rec.category,
        "pool": rec.pool,
        "list_": rec.list_,
        "confidence": rec.confidence,
        "summary": rec.summary,
        "content_sample": (rec.content_sample or "")[:500],
        "thumbnail": _thumbnail_url(out, rec.path),
        "group": group,
        "why": "; ".join(rec.reasons or [])[:400],
        # A REVIEW whose confidence belongs to the blocked delete proposal, not to the REVIEW.
        "demoted": bool((rec.evidence or {}).get("demoted_from_list_2")) or blocked,
        "owner": owner,  # "keep", "discard" (shown as "not needed") or ""
        "owner_stale": owner_stale,  # the file changed after the owner decided
    }


def _casefold(value):
    return value.casefold() if isinstance(value, str) else value


def _sql_review_group(subcategory, reasons, ai_verdict) -> str:
    return _group_of(subcategory, json.loads(reasons) if reasons else [], ai_verdict)


_BLOCKED = "safety rules blocked List 2: "


def _last_starting(reasons: list[str], prefix: str) -> str:
    """Notes such as "kept copy: ..." may follow the safety block, so look at every reason."""
    return next((reason for reason in reversed(reasons) if reason.startswith(prefix)), "")
_DETAIL = re.compile(r"\s*\([^)]*\)")


def _group_of(subcategory, reasons: list[str], ai_verdict) -> str:
    """Why a REVIEW file needs a person, worded the same for every file of that kind.

    Reasons carry file-specific details (a folder description, a project name); the
    group drops them so the page can count and select a whole kind at once.
    """
    blocked = _last_starting(reasons, _BLOCKED)
    if blocked:
        return "blocked: " + _DETAIL.sub("", blocked[len(_BLOCKED) :])
    old = _last_starting(reasons, "file is older than")
    if old:
        return old.split(" — ")[0]
    if subcategory == "REVIEW_DUPLICATE":
        return "duplicate of a file kept for review"
    if ai_verdict == "REVIEW":
        return "model unsure"
    first = reasons[0] if reasons else "no reason recorded"
    return _DETAIL.sub("", first).split(" — ")[0].strip()


def browse_dirs(raw: str) -> dict:
    """List child directories only. An empty path lists drives. A file is refused."""
    text = (raw or "").strip().strip('"')
    if not text:
        return {
            "path": "",
            "parent": None,
            "dirs": [{"name": name, "path": name} for name in _drive_roots()],
            "truncated": False,
        }
    if len(text) == 2 and text[1] == ":" and text[0].isalpha():
        text += "\\"
    folder = Path(text)
    if not folder.is_dir():
        raise ValueError("not a directory")
    parent = None if folder.parent == folder else str(folder.parent)
    dirs = []
    truncated = False
    try:
        children = sorted(folder.iterdir(), key=lambda item: item.name.casefold())
    except OSError as exc:
        return {"path": str(folder), "parent": parent, "dirs": [], "truncated": False, "error": str(exc)}
    for child in children:
        if len(dirs) >= 400:
            truncated = True
            break
        try:
            if child.is_symlink() or not child.is_dir():
                continue
        except OSError:
            continue
        dirs.append({"name": child.name, "path": str(child)})
    return {"path": str(folder), "parent": parent, "dirs": dirs, "truncated": truncated}


def _drive_roots() -> list[str]:
    if os.name == "nt" and hasattr(os, "listdrives"):
        return [root for root in os.listdrives() if os.path.isdir(root)]
    if os.name == "nt":
        return [f"{letter}:\\" for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ" if os.path.isdir(f"{letter}:\\")]
    return ["/"]


def make_server(
    out: Path | str, port: int, *, scan_runner=None, preset: dict | None = None, api_key: str | None = None
) -> ThreadingHTTPServer:
    """`preset` holds scan settings from the command line for the page's form; `api_key` never reaches the page."""
    server = ThreadingHTTPServer((BIND_HOST, port), AuditHandler)
    server.audit_out = Path(out)
    server.preset = dict(preset or {})
    server.preset_api_key = bool(api_key)
    server.scan_session = ScanSession(runner=scan_runner, api_key=api_key)
    server.export_job = ExportJob()
    server.job_lock = threading.Lock()  # held while a scan or an export starts
    return server


DEFAULT_PORT = 8765
_SPARE_PORTS = 10  # 8766-8775 when no --port is given and 8765 is taken


def _bind(out: Path | str, port: int | None, **kwargs) -> ThreadingHTTPServer:
    """A chosen port that is taken is an error with a hint; no port means the first free one."""
    if port is not None:
        try:
            return make_server(out, port, **kwargs)
        except OSError as exc:
            raise OSError(
                f"cannot listen on {BIND_HOST}:{port} ({exc.strerror or exc}); "
                "another program may be using it, so choose another --port"
            ) from exc
    last: OSError | None = None
    for candidate in range(DEFAULT_PORT, DEFAULT_PORT + _SPARE_PORTS + 1):
        try:
            return make_server(out, candidate, **kwargs)
        except OSError as exc:
            last = exc
    raise OSError(
        f"ports {DEFAULT_PORT}-{DEFAULT_PORT + _SPARE_PORTS} on {BIND_HOST} are all taken "
        f"({last.strerror or last}); choose one with --port"
    ) from last


def serve_ui(
    out: Path | str,
    port: int | None = None,
    *,
    open_browser: bool = True,
    preset: dict | None = None,
    api_key: str | None = None,
) -> None:
    """Serve the local page until Ctrl+C. Listens on 127.0.0.1 only."""
    server = _bind(out, port, preset=preset, api_key=api_key)
    bound = server.server_address[1]
    url = f"http://{BIND_HOST}:{bound}/"
    moved = f" (port {DEFAULT_PORT} is taken)" if port is None and bound != DEFAULT_PORT else ""
    print(f"Partition Auditor at {url}{moved}")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.scan_session.shutdown()
        if server.export_job.status()["state"] in ("running", "stopping"):
            print("Stopping the export...", flush=True)
            server.export_job.stop()
            server.export_job.wait()  # a folder export ends after its file, a stopped archive is removed
        server.server_close()


def _thumbnail_url(out: Path | str, path: str) -> str | None:
    import hashlib

    name = hashlib.sha256(path.encode("utf-8")).hexdigest()[:16] + ".jpg"
    candidate = Path(out) / "thumbnails" / name
    if candidate.is_file():
        return "/thumbnails/" + name
    return None


def _one(query: dict[str, list[str]], key: str) -> str:
    values = query.get(key) or [""]
    return str(values[0] or "")


def _int(value: str) -> int | None:
    if value == "":
        return None
    try:
        return int(value)
    except ValueError:
        return None
