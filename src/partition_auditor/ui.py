"""Local page to run a scan and copy KEEP/REVIEW files. Binds to 127.0.0.1 only.

The scan uses the same options as ``partition-auditor scan``. Pause holds the
worker between committed files. Stop records an interrupted scan that can be
resumed. Nothing on the scanned disk is written, moved, renamed, or deleted.
Copying uses copy_keep, which only reads the scanned tree.
"""

from __future__ import annotations

import json
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .copy_keep import copy_selected
from .db import Database
from .scan_session import ScanRequestError, ScanSession, parse_scan_settings

BIND_HOST = "127.0.0.1"

_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Partition Auditor</title>
<style>
body { font-family: sans-serif; margin: 1.5rem; }
table { border-collapse: collapse; width: 100%; }
th, td { border-bottom: 1px solid #ddd; padding: 0.35rem; vertical-align: top; text-align: left; }
img { max-width: 96px; max-height: 64px; }
.row { display: flex; gap: 0.75rem; flex-wrap: wrap; align-items: center; margin-bottom: 0.8rem; }
label { display: inline-flex; gap: 0.35rem; align-items: center; }
button { padding: 0.4rem 0.7rem; }
#log { white-space: pre-wrap; background: #f6f6f6; padding: 0.6rem; }
</style>
</head>
<body>
<h1>Scan</h1>
<p>Same settings as <code>partition-auditor scan</code>. The scanned disk is only read. The database and reports go under the output directory.</p>
<p>Pause waits until the current file is saved, then holds the scan. Continue goes on from the next file. Stop ends the scan the way Ctrl+C does: what was already written stays consistent, and a later scan can resume.</p>
<div class="row">
<label>Source <input id="scan-source" size="42" placeholder="D:\\"></label>
<label>Output <input id="scan-output" size="42" placeholder="E:\\audit"></label>
</div>
<div class="row">
<label>SHA-256 <select id="scan-sha256"><option value="lists" selected>lists</option><option value="all">all</option></select></label>
<label><input id="scan-resume" type="checkbox" checked> Resume</label>
<label><input id="scan-no-ai" type="checkbox"> Disable AI</label>
</div>
<div class="row">
<label>Base URL <input id="scan-base-url" size="36" value="http://127.0.0.1:8888/v1"></label>
<label>Model <input id="scan-model" placeholder="qwen3-4b"></label>
<label>Pass 2 <input id="scan-model-pass2" placeholder="qwen3-8b"></label>
<label>API key <input id="scan-api-key" type="password" autocomplete="off"></label>
<label>Batch <input id="scan-batch-size" type="number" min="1" max="50" value="20"></label>
<label>Timeout <input id="scan-timeout" type="number" min="1" step="any" value="60"></label>
</div>
<div class="row">
<button id="scan-start" type="button">Start</button>
<button id="scan-pause" type="button" disabled>Pause</button>
<button id="scan-continue" type="button" disabled>Continue</button>
<button id="scan-stop" type="button" disabled>Stop</button>
</div>
<h2>Scan progress</h2>
<p>State: <strong id="scan-state">idle</strong> · Phase: <strong id="scan-phase">—</strong> · Files processed: <strong id="scan-files">0</strong> · Errors: <strong id="scan-errors">0</strong></p>
<p id="scan-current"></p>
<p id="scan-message"></p>
<ul id="scan-error-list"></ul>
<h1>Copy files worth keeping</h1>
<p id="source"></p>
<p>This page only reads the scanned partition. It has no delete, move, or rename action.</p>
<div class="row">
<label>List <select id="list"><option value="1" selected>List 1 KEEP/REVIEW</option><option value="near">Near threshold</option><option value="2">List 2</option><option value="3">Register 3</option><option value="all">All files</option></select></label>
<label>Verdict <input id="verdict" placeholder="KEEP or REVIEW"></label>
<label>Category <input id="category"></label>
<label>Pool <input id="pool" placeholder="A, B, or C"></label>
<label>Path contains <input id="path"></label>
<label>Extension <input id="ext" placeholder="pdf"></label>
<label>Min size <input id="min" type="number" min="0" value="0"></label>
<label>Max size <input id="max" type="number" min="0" placeholder="any"></label>
<label>Search <input id="q"></label>
<button id="apply" type="button">Apply</button>
</div>
<div class="row">
<button id="all" type="button">Select all filtered</button>
<button id="none" type="button">Clear selection</button>
<label>Destination folder <input id="dest" size="40" placeholder="E:\\rescue"></label>
<button id="copy" type="button">Copy selected</button>
<span id="count"></span>
</div>
<table>
<thead><tr><th></th><th>Preview</th><th>Path</th><th>Verdict</th><th>Category</th><th>Pool</th><th>Size</th><th>Summary</th></tr></thead>
<tbody id="rows"></tbody>
</table>
<h2>Progress</h2>
<div id="log">No copy yet.</div>
<script>
let files = [];
function params() {
  const q = new URLSearchParams();
  ["list","verdict","category","pool","path","ext","min","max","q"].forEach(id => {
    const el = document.getElementById(id);
    if (el && el.value) q.set(id, el.value);
  });
  return q;
}
function grouped(items) {
  const groups = new Map();
  items.forEach(file => {
    const rel = file.rel_path || file.name;
    const folder = rel.includes("/") ? rel.slice(0, rel.lastIndexOf("/")) : "";
    if (!groups.has(folder)) groups.set(folder, []);
    groups.get(folder).push(file);
  });
  return groups;
}
function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, ch => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch]));
}
function render() {
  const body = document.getElementById("rows");
  body.innerHTML = "";
  const groups = grouped(files);
  groups.forEach((items, folder) => {
    const head = document.createElement("tr");
    head.innerHTML = `<td><input type="checkbox" class="folder" data-folder="${esc(folder)}"></td><td colspan="7"><strong>${esc(folder) || "(top)"}</strong></td>`;
    body.appendChild(head);
    items.forEach(file => {
      const tr = document.createElement("tr");
      const thumb = file.thumbnail ? `<img alt="" src="${esc(file.thumbnail)}">` : "";
      const preview = file.content_sample ? `<div>${esc(file.content_sample.slice(0, 180))}</div>` : "";
      tr.innerHTML = `<td><input type="checkbox" class="file" data-path="${esc(file.path)}" data-folder="${esc(folder)}"></td><td>${thumb}</td><td>${esc(file.rel_path)}</td><td>${esc(file.verdict || "")}</td><td>${esc(file.category || "")}</td><td>${esc(file.pool || "")}</td><td>${esc(file.size)}</td><td>${preview}</td>`;
      body.appendChild(tr);
    });
  });
  document.getElementById("count").textContent = files.length + " shown";
  document.querySelectorAll(".folder").forEach(box => {
    box.addEventListener("change", () => {
      document.querySelectorAll(`.file[data-folder="${box.dataset.folder}"]`).forEach(file => { file.checked = box.checked; });
    });
  });
}
async function load() {
  const response = await fetch("/api/files?" + params().toString());
  const payload = await response.json();
  files = payload.files;
  document.getElementById("source").textContent = "Source (read-only): " + (payload.source || "");
  render();
}
document.getElementById("apply").addEventListener("click", load);
document.getElementById("all").addEventListener("click", () => {
  document.querySelectorAll(".file").forEach(box => { box.checked = true; });
});
document.getElementById("none").addEventListener("click", () => {
  document.querySelectorAll(".file, .folder").forEach(box => { box.checked = false; });
});
document.getElementById("copy").addEventListener("click", async () => {
  const paths = Array.from(document.querySelectorAll(".file:checked")).map(box => box.dataset.path);
  const destination = document.getElementById("dest").value;
  const log = document.getElementById("log");
  log.textContent = "Starting " + paths.length + " file(s)...";
  const response = await fetch("/api/copy", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({destination, paths})});
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  while (true) {
    const chunk = await reader.read();
    if (chunk.done) break;
    buffer += decoder.decode(chunk.value, {stream: true});
    log.textContent = buffer;
  }
});
load();
</script>
<script>
const scanInputs = ["scan-source","scan-output","scan-sha256","scan-resume","scan-no-ai","scan-base-url","scan-model","scan-model-pass2","scan-api-key","scan-batch-size","scan-timeout"];
const phaseNames = {inventory:"Inventory", content:"Content", installation:"Installation", manual_review:"Manual review", classification:"Classification", decisions:"Decisions", reports:"Reports"};
let scanFormReady = false;
let scanSeen = "idle";
function scanSettings() {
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
    timeout: Number(document.getElementById("scan-timeout").value)
  };
}
async function postScan(path, body) {
  const response = await fetch(path, {method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify(body || {})});
  let payload = {};
  try { payload = await response.json(); } catch (err) { payload = {}; }
  if (!response.ok) {
    document.getElementById("scan-message").textContent = payload.error || "Request failed";
    return;
  }
  if (path.endsWith("/start")) document.getElementById("scan-api-key").value = "";
  await refreshScan();
}
async function refreshScan() {
  const response = await fetch("/api/scan");
  const payload = await response.json();
  document.getElementById("scan-state").textContent = payload.state || "idle";
  document.getElementById("scan-phase").textContent = phaseNames[payload.phase] || payload.phase || "—";
  document.getElementById("scan-files").textContent = String(payload.files_processed ?? 0);
  document.getElementById("scan-errors").textContent = String(payload.errors ?? 0);
  document.getElementById("scan-current").textContent = payload.current_path ? ("Current file: " + payload.current_path) : "";
  document.getElementById("scan-message").textContent = payload.error || "";
  const list = document.getElementById("scan-error-list");
  list.innerHTML = "";
  (payload.error_samples || []).forEach(item => {
    const li = document.createElement("li");
    li.textContent = (item.error || "") + " — " + (item.path || "");
    list.appendChild(li);
  });
  const active = payload.state === "running" || payload.state === "paused";
  document.getElementById("scan-start").disabled = active;
  document.getElementById("scan-pause").disabled = payload.state !== "running";
  document.getElementById("scan-continue").disabled = payload.state !== "paused";
  document.getElementById("scan-stop").disabled = !active;
  scanInputs.forEach(id => { const el = document.getElementById(id); if (el) el.disabled = active; });
  if (!scanFormReady) {
    if (payload.output) document.getElementById("scan-output").value = payload.output;
    if (payload.source) document.getElementById("scan-source").value = payload.source;
    scanFormReady = true;
  }
  if ((scanSeen === "running" || scanSeen === "paused") && !active && typeof load === "function") load();
  scanSeen = payload.state;
}
document.getElementById("scan-start").addEventListener("click", () => postScan("/api/scan/start", scanSettings()));
document.getElementById("scan-pause").addEventListener("click", () => postScan("/api/scan/pause", {}));
document.getElementById("scan-continue").addEventListener("click", () => postScan("/api/scan/continue", {}));
document.getElementById("scan-stop").addEventListener("click", () => postScan("/api/scan/stop", {}));
refreshScan();
setInterval(refreshScan, 500);
</script>
</body>
</html>
"""


class AuditHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/":
            body = _PAGE.encode("utf-8")
            self._send(200, "text/html; charset=utf-8", body)
            return
        if parsed.path == "/api/scan":
            payload = json.dumps(
                self.server.scan_session.status(self.server.audit_out), ensure_ascii=False
            ).encode("utf-8")
            self._send(200, "application/json; charset=utf-8", payload)
            return
        if parsed.path == "/api/files":
            payload = json.dumps(query_files(self.server.audit_out, parse_qs(parsed.query)), ensure_ascii=False).encode(
                "utf-8"
            )
            self._send(200, "application/json; charset=utf-8", payload)
            return
        if parsed.path.startswith("/thumbnails/"):
            self._thumbnail(parsed.path[len("/thumbnails/") :])
            return
        self._send(404, "text/plain", b"not found")

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if path in {"/api/scan/start", "/api/scan/pause", "/api/scan/continue", "/api/scan/stop"}:
            self._scan(path.rsplit("/", 1)[-1])
            return
        if path != "/api/copy":
            self._send(404, "text/plain", b"not found")
            return
        length = int(self.headers.get("Content-Length", "0"))
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except json.JSONDecodeError:
            self._send(400, "text/plain", b"expected JSON")
            return
        destination = str(body.get("destination") or "")
        paths = [str(path) for path in body.get("paths") or []]
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
        self.end_headers()

        def progress(result: dict, done: int, total: int) -> None:
            line = json.dumps({"done": done, "total": total, **result}, ensure_ascii=False) + "\n"
            self.wfile.write(line.encode("utf-8"))
            self.wfile.flush()

        try:
            results = copy_selected(self.server.audit_out, destination, paths, progress=progress)
        except (OSError, ValueError) as exc:
            self.wfile.write((json.dumps({"finished": True, "error": str(exc)}) + "\n").encode("utf-8"))
            return
        summary = {
            "finished": True,
            "copied": sum(1 for item in results if item["status"] == "copied"),
            "skipped": sum(1 for item in results if item["status"] == "skipped"),
            "failed": sum(1 for item in results if item["status"] == "failed"),
        }
        self.wfile.write((json.dumps(summary) + "\n").encode("utf-8"))

    def _scan(self, action: str) -> None:
        try:
            if action == "start":
                settings = parse_scan_settings(self._json_object(), default_output=self.server.audit_out)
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

    def _json_object(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length) if length else b""
        if not raw.strip():
            return {}
        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ScanRequestError("expected JSON") from exc
        if not isinstance(body, dict):
            raise ScanRequestError("expected a JSON object")
        return body

    def _thumbnail(self, name: str) -> None:
        root = (Path(self.server.audit_out) / "thumbnails").resolve()
        candidate = (root / name).resolve()
        if candidate.parent != root or not candidate.is_file():
            self._send(404, "text/plain", b"not found")
            return
        data = candidate.read_bytes()
        kind = "image/png" if candidate.suffix.casefold() == ".png" else "image/jpeg"
        self._send(200, kind, data)

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def query_files(out: Path | str, query: dict[str, list[str]]) -> dict:
    database = Database(Path(out) / "database" / "file_audit.sqlite")
    database.open()
    try:
        source = database.get_meta("source_root") or ""
        records = [rec for rec in database.iter_files() if not rec.is_dir]
    finally:
        database.close()
    which = _one(query, "list") or "1"
    verdict = _one(query, "verdict").casefold()
    category = _one(query, "category").casefold()
    pool = _one(query, "pool").casefold()
    path_filter = _one(query, "path").casefold()
    ext = _one(query, "ext").casefold().lstrip(".")
    text = _one(query, "q").casefold()
    minimum = _int(_one(query, "min"))
    maximum = _int(_one(query, "max"))
    chosen = []
    for rec in records:
        if which == "near" and not rec.evidence.get("near_threshold"):
            continue
        if which not in {"all", "near"} and rec.list_ != which:
            continue
        if verdict and (rec.verdict or "").casefold() != verdict:
            continue
        if category and category not in (rec.category or "").casefold():
            continue
        if pool and (rec.pool or "").casefold() != pool:
            continue
        if path_filter and path_filter not in rec.path.casefold() and path_filter not in rec.rel_path.casefold():
            continue
        if ext and rec.ext != ext:
            continue
        if minimum is not None and rec.size < minimum:
            continue
        if maximum is not None and rec.size > maximum:
            continue
        blob = " ".join([rec.path, rec.rel_path, rec.name, rec.summary or "", rec.content_sample or ""]).casefold()
        if text and text not in blob:
            continue
        thumb = _thumbnail_url(out, rec.path)
        chosen.append(
            {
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
                "thumbnail": thumb,
            }
        )
    chosen.sort(key=lambda item: (item["rel_path"] or "").casefold())
    return {"source": source, "files": chosen}


def make_server(out: Path | str, port: int, *, scan_runner=None) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((BIND_HOST, port), AuditHandler)
    server.audit_out = Path(out)
    server.scan_session = ScanSession(runner=scan_runner)
    return server


def serve_ui(out: Path | str, port: int = 8765, *, open_browser: bool = True) -> None:
    """Serve the local page until Ctrl+C. Listens on 127.0.0.1 only."""
    server = make_server(out, port)
    url = f"http://{BIND_HOST}:{server.server_address[1]}/"
    print(f"Partition Auditor at {url}")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.scan_session.shutdown()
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
