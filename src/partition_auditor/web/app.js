let PAGE = 80;
const STORE = "partition-auditor-ui";
const phaseNames = {counting:"Counting", inventory:"Inventory", content:"Content", installation:"Installation", manual_review:"Manual review", classification:"Classification", decisions:"Decisions", reports:"Reports"};
const listNames = {"1":"List 1 KEEP/REVIEW", near:"Near threshold", "2":"List 2", "3":"Register 3", all:"All files"};
const scanInputs = ["scan-source","scan-output","scan-sha256","scan-resume","scan-no-ai","scan-base-url","scan-model","scan-model-pass2","scan-folder-provider","scan-jevm-model","scan-jevm-key","scan-api-key","scan-batch-size","scan-timeout","scan-temperature","scan-temperature-pass2","scan-parallel-requests","scan-io-workers"];
let files = [];
let total = 0;
let page = 0;
let sortKey = "rel_path";
let sortDir = "asc";
let loadGen = 0;
let emptyMessage = "No files match these filters.";
let groupFilter = "";
const selected = new Map();
let activePath = "";
let anchorPath = "";
let markBusy = false;
let foldersOpen = false;
let detailsTimer = 0;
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

// <prefs-logic> Pure functions, no DOM: tests/test_ui_prefs.py runs this block with node.
const THEMES = ["system", "light", "dark"];
function parsePrefs(raw) {
  // Anything but a JSON object (null, an array, a string, broken text) means no settings.
  try {
    const data = JSON.parse(raw || "{}");
    return data && typeof data === "object" && !Array.isArray(data) ? data : {};
  } catch (err) { return {}; }
}
function currentTheme(prefs) {
  return THEMES.includes(prefs.theme) ? prefs.theme : "system";
}
function nextTheme(prefs) {
  return THEMES[(THEMES.indexOf(currentTheme(prefs)) + 1) % THEMES.length];
}
// </prefs-logic>
// <list-logic> Pure functions, no DOM: tests/test_list_controls.py runs this block with node.
const PAGE_SIZES = [25, 50, 80, 200, 500];
const DEFAULT_PAGE = 80;
function validPageSize(value) {
  // Stored junk (a string, a number that is not offered, null) means the default.
  return PAGE_SIZES.includes(value) ? value : DEFAULT_PAGE;
}
function extensionChoices(list, current) {
  // Any, then the extensions of the last answer; a chosen one that is not in it stays as an extra option.
  const out = [{value: "", label: "Any"}];
  (Array.isArray(list) ? list : []).forEach(item => {
    if (!item || typeof item.ext !== "string" || !item.ext) return;
    out.push({value: item.ext, label: item.ext + " (" + (Number(item.count) || 0).toLocaleString("en-US") + ")"});
  });
  if (current && !out.some(opt => opt.value === current)) out.push({value: current, label: current});
  return out;
}
function effectiveOwner(owner, hide) {
  // An Owner filter chosen explicitly wins; otherwise hiding reviewed files means "not marked".
  return owner || (hide ? "none" : "");
}
function leavesList(eff, decision) {
  // Does a file just marked `decision` drop out of a list filtered by the effective owner `eff`?
  if (eff === "none") return decision !== null;
  return eff ? decision !== eff : false;
}
function neighbourActive(paths, active, gone) {
  // The row to make active when the active one leaves the list: the next one that stays, else the previous.
  const at = paths.indexOf(active);
  if (at < 0) return "";
  const goneSet = new Set(gone);
  for (let i = at + 1; i < paths.length; i++) if (!goneSet.has(paths[i])) return paths[i];
  for (let i = at - 1; i >= 0; i--) if (!goneSet.has(paths[i])) return paths[i];
  return "";
}
const COLUMN_DEFAULTS = [40, 76, 320, 110, 150, 120, 56, 80, 360];
const MIN_COLUMN = 40;
const MAX_COLUMN = 2000;
function validColumns(value) {
  // Stored widths count only when every column has a finite width of at least the minimum.
  const ok = Array.isArray(value) && value.length === COLUMN_DEFAULTS.length
    && value.every(n => typeof n === "number" && Number.isFinite(n) && n >= MIN_COLUMN && n <= MAX_COLUMN);
  return ok ? value.slice() : COLUMN_DEFAULTS.slice();
}
function resizedColumns(widths, index, width) {
  const out = widths.slice();
  out[index] = Math.min(MAX_COLUMN, Math.max(MIN_COLUMN, Math.round(Number(width) || 0)));
  return out;
}
function resetColumn(widths, index) {
  const out = widths.slice();
  out[index] = COLUMN_DEFAULTS[index];
  return out;
}
// </list-logic>
// <selection-logic> Pure functions, no DOM: tests/test_selection.py runs this block with node.
const MARK_KEYS = {k: "keep", n: "discard", u: null};
function keyAction(key, mods) {
  if (mods.meta || mods.alt || mods.folders) return null;
  // A held key would mark one file after another as the active row moves on.
  if (mods.repeat && Object.prototype.hasOwnProperty.call(MARK_KEYS, key)) return null;
  if (mods.ctrl) return (key === "a" || key === "A") && !mods.shift ? "selectAll" : null;
  if (key === "ArrowDown") return mods.shift ? "extendDown" : "down";
  if (key === "ArrowUp") return mods.shift ? "extendUp" : "up";
  if (key === "j") return "down";
  if (key === " ") return "toggle";
  if (key === "Enter") return "open";
  if (Object.prototype.hasOwnProperty.call(MARK_KEYS, key)) return "mark";
  return null;
}
function stepIndex(index, delta, count) {
  if (count <= 0) return -1;
  if (index < 0) return 0;
  return Math.max(0, Math.min(count - 1, index + delta));
}
function rangePaths(paths, from, to) {
  const b = paths.indexOf(to);
  if (b < 0) return [];
  const a = paths.indexOf(from);
  if (a < 0) return [paths[b]];
  return paths.slice(Math.min(a, b), Math.max(a, b) + 1);
}
function rangeSelection(selectedKeys, pagePaths, anchor, to) {
  // The rows of this page become the range from the anchor to the target; other pages are left alone.
  const out = new Set(selectedKeys);
  pagePaths.forEach(path => out.delete(path));
  rangePaths(pagePaths, anchor, to).forEach(path => out.add(path));
  return out;
}
function toggled(selectedKeys, path) {
  const out = new Set(selectedKeys);
  if (out.has(path)) out.delete(path); else out.add(path);
  return out;
}
function pageToggle(selectedKeys, pagePaths, on) {
  const out = new Set(selectedKeys);
  pagePaths.forEach(path => { if (on) out.add(path); else out.delete(path); });
  return out;
}
function pageSelectionState(selectedKeys, pagePaths) {
  const have = new Set(selectedKeys);
  const n = pagePaths.filter(path => have.has(path)).length;
  if (!n) return "none";
  return n === pagePaths.length ? "all" : "some";
}
function markTargets(selectedKeys, activeRow) {
  // The selection when there is one, else the active row.
  const picked = Array.from(selectedKeys);
  if (picked.length) return picked;
  return activeRow ? [activeRow] : [];
}
function offerSelectFiltered(state, total, pageCount) {
  return state === "all" && total > pageCount;
}
function offPageCount(targets, pagePaths) {
  const here = new Set(pagePaths);
  return Array.from(targets).filter(path => !here.has(path)).length;
}
function validAnchor(pagePaths, anchor, path) {
  // An anchor left on another page cannot start a range here.
  return pagePaths.includes(anchor) ? anchor : path;
}
// </selection-logic>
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
function hideActive() {
  return !document.getElementById("owner").value && document.getElementById("hide-reviewed").checked;
}
function params(keepMarked) {
  // keepMarked: the folder tools work on every file under the filters, marked ones too.
  const q = new URLSearchParams();
  ["list","verdict","category","pool","path","ext","q"].forEach(id => {
    const el = document.getElementById(id);
    if (el && el.value) q.set(id, el.value);
  });
  const owner = effectiveOwner(document.getElementById("owner").value, !keepMarked && document.getElementById("hide-reviewed").checked);
  if (owner) q.set("owner", owner);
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
    folderProvider: document.getElementById("scan-folder-provider").value,
    jevModel: document.getElementById("scan-jevm-model").value,
    batch: document.getElementById("scan-batch-size").value,
    timeout: document.getElementById("scan-timeout").value,
    temperature: document.getElementById("scan-temperature").value,
    temperaturePass2: document.getElementById("scan-temperature-pass2").value,
    parallelRequests: document.getElementById("scan-parallel-requests").value,
    ioWorkers: document.getElementById("scan-io-workers").value
  };
  data.exportFormat = document.getElementById("export-format").value;
  data.exportLevel = document.getElementById("export-level").value;
  data.exportVolume = document.getElementById("export-volume").value;
  // The same key also holds the theme and the panel states (navMin, detailsMin, ...): merge, never replace.
  try { localStorage.setItem(STORE, JSON.stringify(Object.assign(uiPrefs(), data))); } catch (err) {}
}
function restoreLocal() {
  const data = uiPrefs();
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
  if (data.folderProvider) document.getElementById("scan-folder-provider").value = data.folderProvider;
  if (data.jevModel) document.getElementById("scan-jevm-model").value = data.jevModel;
  if (data.batch) document.getElementById("scan-batch-size").value = data.batch;
  if (data.timeout) document.getElementById("scan-timeout").value = data.timeout;
  if (typeof data.temperature === "string") document.getElementById("scan-temperature").value = data.temperature;
  if (typeof data.temperaturePass2 === "string") document.getElementById("scan-temperature-pass2").value = data.temperaturePass2;
  if (data.parallelRequests) document.getElementById("scan-parallel-requests").value = data.parallelRequests;
  if (data.ioWorkers) document.getElementById("scan-io-workers").value = data.ioWorkers;
  if (data.exportFormat) document.getElementById("export-format").value = data.exportFormat;
  if (data.exportLevel) document.getElementById("export-level").value = data.exportLevel;
  if (typeof data.exportVolume === "string") document.getElementById("export-volume").value = data.exportVolume;
  if (typeof data.hideReviewed === "boolean") document.getElementById("hide-reviewed").checked = data.hideReviewed;
  PAGE = validPageSize(data.pageSize);
  document.getElementById("page-size").value = String(PAGE);
}
function showTab(name) {
  ["scan", "files", "export", "help"].forEach(id => {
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
  const canMark = !markBusy && !foldersOpen && (selected.size > 0 || currentActive() !== "");
  ["mark-keep", "mark-discard", "mark-clear"].forEach(id => { document.getElementById(id).disabled = !canMark; });
  document.getElementById("export-selected").disabled = !selected.size;
  document.getElementById("select-filtered").hidden = !offerSelectFiltered(pageSelectionState(Array.from(selected.keys()), pagePaths()), total, files.length);
  setText("select-filtered-n", total.toLocaleString());
  document.getElementById("prev").disabled = page <= 0;
  document.getElementById("next").disabled = !total || (page + 1) * PAGE >= total;
  exportReady();
}
function pagePaths() {
  return files.map(file => file.path);
}
function currentActive() {
  return files.some(file => file.path === activePath) ? activePath : "";
}
function focusTable() {
  document.getElementById("table-wrap").focus({preventScroll: true});
}
function flashNote(text) {
  setText("flash", text);
  clearTimeout(flashNote.timer);
  flashNote.timer = setTimeout(() => setText("flash", ""), 3000);
}
function paintRows() {
  document.querySelectorAll("#rows tr[data-path]").forEach(tr => {
    const on = selected.has(tr.dataset.path);
    tr.classList.toggle("sel", on);
    tr.classList.toggle("act", tr.dataset.path === activePath);
    const box = tr.querySelector("input.file");
    if (box) box.checked = on;
  });
  document.querySelectorAll("#rows input.folder").forEach(box => {
    const folder = box.dataset.folder;
    const here = files.filter(file => folderOf(file) === folder);
    const n = here.filter(file => selected.has(file.path)).length;
    if (fullFolders.has(folder) && n < here.length) fullFolders.delete(folder);
    box.checked = fullFolders.has(folder) || (here.length > 0 && n === here.length);
    box.indeterminate = !box.checked && n > 0;
  });
  const state = pageSelectionState(Array.from(selected.keys()), pagePaths());
  const head = document.getElementById("page-all");
  head.checked = state === "all";
  head.indeterminate = state === "some";
  updateCount();
}
function applySelection(next) {
  Array.from(selected.keys()).forEach(path => { if (!next.has(path)) selected.delete(path); });
  files.forEach(file => { if (next.has(file.path) && !selected.has(file.path)) selected.set(file.path, Number(file.size) || 0); });
  paintRows();
}
function setActive(path, delay) {
  activePath = path;
  paintRows();
  const row = Array.from(document.querySelectorAll("#rows tr[data-path]")).find(tr => tr.dataset.path === path);
  if (row) row.scrollIntoView({block: "nearest"});
  clearTimeout(detailsTimer);
  detailsTimer = setTimeout(() => openDetails(path), delay);
}
function clickRow(path, ev) {
  // A plain click moves the active row only; Ctrl toggles the row, Shift selects the range from the anchor.
  if (ev.shiftKey) {
    anchorPath = validAnchor(pagePaths(), anchorPath, path);
    applySelection(rangeSelection(selected.keys(), pagePaths(), anchorPath, path));
  } else {
    if (ev.ctrlKey || ev.metaKey) applySelection(toggled(selected.keys(), path));
    anchorPath = path;
  }
  setActive(path, 0);
  focusTable();
}
function clickBox(path, on, shift) {
  if (shift) {
    anchorPath = validAnchor(pagePaths(), anchorPath, path);
    applySelection(rangeSelection(selected.keys(), pagePaths(), anchorPath, path));
  } else {
    applySelection(pageToggle(selected.keys(), [path], on));
    anchorPath = path;
  }
  setActive(path, 0);
  focusTable();
}
function moveActive(delta, extend) {
  const paths = pagePaths();
  const from = paths.indexOf(activePath);
  const index = stepIndex(from, delta, paths.length);
  if (index < 0) return;
  const path = paths[index];
  if (extend) {
    if (paths.indexOf(anchorPath) < 0) anchorPath = from >= 0 ? activePath : path;
    applySelection(rangeSelection(selected.keys(), paths, anchorPath, path));
  } else {
    anchorPath = path;
  }
  setActive(path, 120);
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
    paintRows();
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
    tr.dataset.path = file.path;
    const pick = document.createElement("td");
    const fileBox = document.createElement("input");
    fileBox.type = "checkbox";
    fileBox.className = "file";
    fileBox.dataset.path = file.path;
    fileBox.dataset.folder = folder;
    fileBox.checked = selected.has(file.path);
    fileBox.addEventListener("click", ev => {
      ev.stopPropagation();
      clickBox(file.path, fileBox.checked, ev.shiftKey);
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
    const name = document.createElement("span");
    name.className = "name";
    name.textContent = file.name || file.rel_path || "";
    tr.addEventListener("click", ev => { if (ev.target.tagName !== "INPUT") clickRow(file.path, ev); });
    const where = document.createElement("span");
    where.className = "folder-name";
    where.textContent = folder;
    pathCell.className = "file-cell";
    pathCell.title = file.rel_path || file.path || "";
    pathCell.appendChild(name);
    pathCell.appendChild(document.createTextNode(" "));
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
    if (file.owner) {
      const restore = document.createElement("button");
      restore.type = "button";
      restore.className = "restore";
      restore.textContent = "Restore";
      restore.title = "Remove the mark from this file";
      restore.addEventListener("click", ev => { ev.stopPropagation(); markPaths([file.path], null); });
      ownerCell.appendChild(restore);
    }
    ownerCell.appendChild(document.createTextNode(ownerText(file)));
    const category = document.createElement("td");
    category.textContent = file.category || "";
    const pool = document.createElement("td");
    pool.textContent = file.pool || "";
    const size = document.createElement("td");
    size.textContent = formatSize(file.size);
    size.className = "num";
    const summary = document.createElement("td");
    summary.className = "summary-cell";
    summary.textContent = file.summary || "";
    const more = [];
    if (file.content_sample) more.push(String(file.content_sample).slice(0, 180));
    if (file.why) more.push("Why: " + file.why);
    if (more.length) {
      const tail = document.createElement("span");
      tail.className = "sample";
      tail.textContent = (file.summary ? " · " : "") + more.join(" · ");
      summary.appendChild(tail);
    }
    summary.title = [file.summary || ""].concat(more).filter(Boolean).join("\n");
    [pick, preview, pathCell, verdict, ownerCell, category, pool, size, summary].forEach(cell => tr.appendChild(cell));
    body.appendChild(tr);
  });
  paintRows();
}
const OWNER_WORDS = {keep: "keep", discard: "not needed"};
function ownerText(file) {
  if (!file.owner) return "";
  return (OWNER_WORDS[file.owner] || file.owner) + (file.owner_stale ? " (file changed)" : "");
}
function renderExtensions(list) {
  const select = document.getElementById("ext");
  const current = select.value;
  select.innerHTML = "";
  extensionChoices(list, current).forEach(choice => {
    const opt = document.createElement("option");
    opt.value = choice.value;
    opt.textContent = choice.label;
    select.appendChild(opt);
  });
  select.value = current;
}
function renderHideReviewed(marked) {
  const box = document.getElementById("hide-reviewed");
  const explicit = document.getElementById("owner").value !== "";
  const n = Number(marked) || 0;
  box.disabled = explicit;
  box.parentElement.title = explicit ? "The Owner filter decides which marked files are shown" : "Do not list the files you already marked keep or not needed";
  const show = document.getElementById("show-hidden");
  show.hidden = !(hideActive() && n > 0);
  show.textContent = "Show " + n.toLocaleString() + " hidden";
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
  if (!paths.length || markBusy) return false;
  markBusy = true;
  updateCount();
  try {
    return await saveMarks(paths, decision);
  } finally {
    markBusy = false;
    updateCount();
  }
}
async function saveMarks(paths, decision) {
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
  // A marked file leaves the list while reviewed files are hidden: the active row moves to its neighbour
  // and the file leaves the selection too.
  const fallback = neighbourActive(pagePaths(), activePath, paths);
  const leaves = leavesList(effectiveOwner(document.getElementById("owner").value, document.getElementById("hide-reviewed").checked), decision);
  if (leaves) paths.forEach(path => selected.delete(path));
  const word = decision === "keep" ? "marked keep" : decision === "discard" ? "marked not needed" : "mark cleared";
  flashNote(fileCount(paths.length) + " " + word);
  afterMark = {from: activePath, to: fallback};
  await load(false);
  loadExportSummary();
  // The panel may show a file from another page: refresh it too, since its mark just changed.
  const show = activePath || (detailsPath && paths.includes(detailsPath) ? detailsPath : "");
  if (show) openDetails(show);
  return true;
}
function markSelected(decision) {
  const targets = markTargets(selected.keys(), currentActive());
  const far = offPageCount(targets, pagePaths());
  if (far > 0 && !window.confirm("Mark " + fileCount(targets.length) + ", " + far.toLocaleString() + " of them on other pages?")) return Promise.resolve(false);
  return markPaths(targets, decision);
}
function fillOwnerActions(path) {
  const host = document.getElementById("details-owner-actions");
  host.innerHTML = "";
  [["Mark keep", "keep"], ["Mark not needed", "discard"], ["Clear mark", null]].forEach(([text, decision]) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = text;
    btn.addEventListener("click", async () => {
      await markPaths([path], decision);
    });
    host.appendChild(btn);
  });
}
document.getElementById("export-selected").addEventListener("click", () => {
  const box = document.querySelector('input[name="export-select"][value="paths"]');
  if (box && !box.disabled) box.checked = true;
  tabChosen = true;
  showTab("export");
  exportReady();
});
document.getElementById("mark-keep").addEventListener("click", () => markSelected("keep"));
document.getElementById("mark-discard").addEventListener("click", () => markSelected("discard"));
document.getElementById("mark-clear").addEventListener("click", () => markSelected(null));
document.addEventListener("keydown", async ev => {
  if (document.getElementById("panel-files").hidden || document.querySelector("dialog[open]")) return;
  const tag = ev.target && ev.target.tagName;
  if (tag === "INPUT" || tag === "SELECT" || tag === "TEXTAREA" || tag === "BUTTON") return;
  const action = keyAction(ev.key, {ctrl: ev.ctrlKey, shift: ev.shiftKey, alt: ev.altKey, meta: ev.metaKey, repeat: ev.repeat, folders: foldersOpen});
  if (!action) return;
  if (ev.target !== document.body && !document.getElementById("table-wrap").contains(ev.target)) return;
  ev.preventDefault();
  const active = currentActive();
  if (action === "down" || action === "up") moveActive(action === "down" ? 1 : -1, false);
  else if (action === "extendDown" || action === "extendUp") moveActive(action === "extendDown" ? 1 : -1, true);
  else if (action === "selectAll") applySelection(pageToggle(selected.keys(), pagePaths(), true));
  else if (action === "toggle" && active) { applySelection(toggled(selected.keys(), active)); anchorPath = active; }
  else if (action === "open" && active) {
    if (document.getElementById("details").classList.contains("min")) { saveUiPref("detailsMin", false); applyDetailsMin(false); }
    openDetails(active);
  } else if (action === "mark") markSelected(MARK_KEYS[ev.key]);
});
document.getElementById("page-all").addEventListener("change", ev => {
  applySelection(pageToggle(selected.keys(), pagePaths(), ev.target.checked));
  focusTable();
});
document.getElementById("select-filtered").addEventListener("click", () => document.getElementById("all").click());
document.getElementById("table-wrap").tabIndex = 0;
async function setFolderSelected(folder, on) {
  const gen = (folderGen.get(folder) || 0) + 1;
  folderGen.set(folder, gen);
  const q = params();
  if (folder) q.set("path", folder);
  q.set("paths_only", "1");
  let payload;
  try {
    const response = await fetch("/api/files?" + q.toString());
    payload = await response.json();
  } catch (err) {
    if (folderGen.get(folder) !== gen) return;
    document.getElementById("log").textContent = "Could not select files.";
    render();
    return;
  }
  if (folderGen.get(folder) !== gen) return;
  (payload.files || []).forEach(file => {
    if (folderOf(file) !== folder) return;
    if (on) selected.set(file.path, Number(file.size) || 0);
    else selected.delete(file.path);
  });
  if (on) fullFolders.add(folder); else fullFolders.delete(folder);
  render();
}
let afterMark = null;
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
  if (afterMark) {
    // The neighbour replaces the active row only if the user has not moved since the mark.
    if (!files.some(file => file.path === activePath)) {
      activePath = activePath === afterMark.from && files.some(file => file.path === afterMark.to) ? afterMark.to : "";
      anchorPath = activePath;
    }
    afterMark = null;
  }
  document.getElementById("source").textContent = "Source (read-only): " + (payload.source || "");
  if (payload.no_scan) emptyMessage = "No scan in this folder yet. Start one on the Scan tab, or open the output folder of an earlier scan.";
  else if (!total && !(payload.lists && payload.lists.all)) emptyMessage = "No files yet. Start a scan, then review them here.";
  else if (!total) emptyMessage = "No files match these filters.";
  labelLists(payload.lists, payload.list_sizes);
  renderExtensions(payload.extensions);
  renderHideReviewed(payload.marked_count);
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
["list","verdict","owner","pool","ext"].forEach(id => {
  document.getElementById(id).addEventListener("change", () => { if (id !== "pool") groupFilter = ""; if (id === "owner") remember(); load(true); if (id === "ext") focusTable(); });
});
["category","path","min","max","q"].forEach(id => {
  document.getElementById(id).addEventListener("keydown", ev => {
    if (ev.key === "Enter") { ev.preventDefault(); document.getElementById("apply").click(); }
  });
});
document.getElementById("hide-reviewed").addEventListener("change", ev => {
  saveUiPref("hideReviewed", ev.target.checked);
  load(true);
  focusTable();
});
document.getElementById("show-hidden").addEventListener("click", () => {
  document.getElementById("hide-reviewed").checked = false;
  saveUiPref("hideReviewed", false);
  load(true);
  focusTable();
});
document.getElementById("page-size").addEventListener("change", ev => {
  PAGE = validPageSize(Number(ev.target.value));
  ev.target.value = String(PAGE);
  saveUiPref("pageSize", PAGE);
  load(true);
  focusTable();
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
    paintRows();
  } catch (err) {
    document.getElementById("log").textContent = "Could not select files.";
  } finally {
    button.disabled = false;
  }
});
document.getElementById("none").addEventListener("click", () => {
  selected.clear();
  fullFolders.clear();
  paintRows();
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
  document.getElementById("files-wrap").hidden = open;
  const toggle = document.getElementById("folders-toggle");
  toggle.textContent = open ? "Show files here" : "Folders";
  toggle.title = open ? "List the files below this folder" : "Show the size of each folder here";
  if (open) loadFolders();
}
async function loadFolders() {
  const gen = ++folderViewGen;
  const q = params(true);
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
    const q = params(true);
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
    folder_provider: document.getElementById("scan-folder-provider").value,
    jev_model: document.getElementById("scan-jevm-model").value,
    jev_api_key: document.getElementById("scan-jevm-key").value,
    api_key: document.getElementById("scan-api-key").value,
    batch_size: Number(document.getElementById("scan-batch-size").value),
    timeout: Number(document.getElementById("scan-timeout").value),
    temperature: temperature === "" ? null : Number(temperature),
    temperature_pass2: temperaturePass2 === "" ? null : Number(temperaturePass2),
    parallel_requests: Number(document.getElementById("scan-parallel-requests").value || 1),
    io_workers: Number(document.getElementById("scan-io-workers").value || 4)
  };
}
function applySettings(settings) {
  // Sets only the keys present, so command-line values leave the other remembered fields alone.
  if (!settings) return;
  const fields = {source:"scan-source", sha256:"scan-sha256", base_url:"scan-base-url", model:"scan-model", model_pass2:"scan-model-pass2", folder_provider:"scan-folder-provider", jev_model:"scan-jevm-model", batch_size:"scan-batch-size", timeout:"scan-timeout", temperature:"scan-temperature", temperature_pass2:"scan-temperature-pass2", parallel_requests:"scan-parallel-requests", io_workers:"scan-io-workers"};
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
  ["scan-base-url","scan-model","scan-model-pass2","scan-folder-provider","scan-api-key","scan-batch-size","scan-timeout","scan-temperature","scan-temperature-pass2","scan-parallel-requests","scan-load-models","scan-check"].forEach(id => {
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
  if (state === "running" || state === "paused") document.title = pctText + (phaseNames[payload.phase] || payload.phase || "Scan") + " — DataKeepr";
  else if (state === "finished") document.title = "Done — DataKeepr";
  else if (state === "stopped" || state === "failed") document.title = "Stopped — DataKeepr";
  else document.title = "DataKeepr";
  const active = state === "running" || state === "paused";
  if (!scanFormReady) {
    if (payload.output) document.getElementById("scan-output").value = payload.output;
    if (payload.source) document.getElementById("scan-source").value = payload.source;
    // A running scan shows its own settings; otherwise command-line values override the remembered ones.
    applySettings(active ? payload.settings : payload.preset);
    if (payload.preset_api_key) document.getElementById("scan-api-key").placeholder = "from the command line";
    scanFormReady = true;
    if (!tabChosen) showTab((state === "finished" || state === "stopped") ? "files" : "scan");
  }
  syncLocked(active);
  document.getElementById("scan-done").hidden = !(state === "finished" || state === "stopped");
  if ((scanSeen === "running" || scanSeen === "paused") && !active) { load(true); loadExportSummary(); }
  scanSeen = state;
}
const modelCheckBody = () => {
  const body = scanSettings();
  return {base_url: body.base_url, model: body.model, model_pass2: body.model_pass2, api_key: body.api_key,
    folder_provider: body.folder_provider, jev_model: body.jev_model, jev_api_key: body.jev_api_key,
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
document.getElementById("tab-files").addEventListener("click", () => { tabChosen = true; showTab("files"); });
document.getElementById("tab-export").addEventListener("click", () => { tabChosen = true; showTab("export"); });
document.getElementById("tab-help").addEventListener("click", () => { tabChosen = true; showTab("help"); });
document.getElementById("goto-review").addEventListener("click", () => { tabChosen = true; showTab("files"); load(false); });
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
let shownPath = "";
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
  let response;
  try { response = await fetch("/api/file?path=" + encodeURIComponent(path)); } catch (err) { return; }
  if (!response.ok || detailsPath !== path) return;
  let data;
  try { data = await response.json(); } catch (err) { return; }
  if (detailsPath !== path) return;
  fillDetails(data);
  shownPath = path;
  fillOwnerActions(path);
  document.getElementById("details-empty").hidden = true;
  document.getElementById("details-main").hidden = false;
}
document.getElementById("details-copy").addEventListener("click", () => {
  if (navigator.clipboard) navigator.clipboard.writeText(shownPath);
});
function schedulePoll() {
  const state = document.getElementById("scan-state").textContent;
  const wait = (state === "running" || state === "paused") ? 500 : 2000;
  setTimeout(async () => {
    try { await refreshScan(); } catch (err) { setText("scan-message", "Lost contact with the local page."); }
    schedulePoll();
  }, wait);
}
// Theme and sidebar state live under their own key; a value that is not one of the known ones means the default.
const UI_KEY = "partition-auditor-ui";
function uiPrefs() {
  let raw = "";
  try { raw = localStorage.getItem(UI_KEY); } catch (err) { raw = ""; }
  return parsePrefs(raw);
}
function saveUiPref(key, value) {
  const data = uiPrefs();
  data[key] = value;
  try { localStorage.setItem(UI_KEY, JSON.stringify(data)); } catch (err) {}
}
function applyTheme(theme) {
  if (theme === "light" || theme === "dark") document.documentElement.dataset.theme = theme;
  else delete document.documentElement.dataset.theme;
  setText("theme-label", "Theme: " + theme);
  document.getElementById("theme-toggle").title = "Theme: " + theme + " (click to change)";
}
function applyNavMin(min) {
  document.body.classList.toggle("nav-min", min);
}
document.getElementById("theme-toggle").addEventListener("click", () => {
  const next = nextTheme(uiPrefs());
  saveUiPref("theme", next);
  applyTheme(next);
});
document.getElementById("nav-toggle").addEventListener("click", () => {
  const min = !document.body.classList.contains("nav-min");
  saveUiPref("navMin", min);
  applyNavMin(min);
});
let columnWidths = COLUMN_DEFAULTS.slice();
function applyColumns() {
  // The last column (Summary) has no width of its own: it takes the room the others leave, so a dragged
  // edge follows the pointer. Its stored width is the least the table gives it.
  const table = document.getElementById("files-table");
  const last = columnWidths.length - 1;
  document.querySelectorAll("#cols col").forEach((col, i) => { col.style.width = i < last ? columnWidths[i] + "px" : ""; });
  table.style.setProperty("--tw", columnWidths.reduce((a, b) => a + b, 0) + "px");
}
function initColumns() {
  columnWidths = validColumns(uiPrefs().columns);
  const cols = document.getElementById("cols");
  cols.innerHTML = "";
  columnWidths.forEach(() => cols.appendChild(document.createElement("col")));
  document.querySelectorAll("#files-table thead th").forEach((th, i) => {
    if (i === 0) return;
    const grip = document.createElement("span");
    grip.className = "grip";
    grip.title = "Drag to resize, double-click to reset";
    grip.addEventListener("pointerdown", ev => {
      if (ev.button !== 0) return;
      ev.preventDefault();
      ev.stopPropagation();
      // The widths as shown now: the dragged column grows by exactly the distance moved. A click without
      // a move changes and saves nothing.
      const shown = validColumns(Array.from(th.parentElement.children).map(cell => Math.max(MIN_COLUMN, Math.min(MAX_COLUMN, Math.round(cell.getBoundingClientRect().width)))));
      shown[shown.length - 1] = columnWidths[shown.length - 1];
      const x0 = ev.clientX;
      let moved = false;
      let done = false;
      grip.setPointerCapture(ev.pointerId);
      grip.classList.add("drag");
      const move = e => {
        moved = true;
        columnWidths = resizedColumns(shown, i, shown[i] + e.clientX - x0);
        applyColumns();
      };
      const stop = () => {
        if (done) return;
        done = true;
        grip.removeEventListener("pointermove", move);
        grip.removeEventListener("pointerup", stop);
        grip.removeEventListener("pointercancel", stop);
        grip.removeEventListener("lostpointercapture", stop);
        grip.classList.remove("drag");
        if (moved) saveUiPref("columns", columnWidths);
      };
      grip.addEventListener("pointermove", move);
      grip.addEventListener("pointerup", stop);
      grip.addEventListener("pointercancel", stop);
      grip.addEventListener("lostpointercapture", stop);
    });
    grip.addEventListener("dblclick", ev => {
      ev.stopPropagation();
      columnWidths = resetColumn(columnWidths, i);
      applyColumns();
      saveUiPref("columns", columnWidths);
    });
    th.appendChild(grip);
  });
  applyColumns();
}
function applyDetailsMin(min) {
  document.getElementById("details").classList.toggle("min", min);
  document.getElementById("details-toggle").textContent = min ? "«" : "»";
}
document.getElementById("details-toggle").addEventListener("click", () => {
  const min = !document.getElementById("details").classList.contains("min");
  saveUiPref("detailsMin", min);
  applyDetailsMin(min);
});
applyTheme(currentTheme(uiPrefs()));
applyNavMin(uiPrefs().navMin === true);
applyDetailsMin(uiPrefs().detailsMin === true);
restoreLocal();
initColumns();
showTab("scan");
syncLocked(false);
load(true);
refreshScan();
schedulePoll();
