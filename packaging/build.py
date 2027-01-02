"""Build dist/DataKeepr/DataKeepr.exe and check it in a clean environment.

Usage (from the repository root, with the project venv):
    .venv/Scripts/python.exe packaging/build.py

Steps:
1. PyInstaller builds dist/DataKeepr/ from packaging/DataKeepr.spec.
2. An editable `rules\\` folder is copied next to the exe (so the owner can edit YAMLs).
3. The whole folder is copied into a scratch directory and run there with PATH cut
   down to System32, to prove it works without Python on the machine:
     a. `DataKeepr.exe help`
     b. `DataKeepr.exe scan <fixture> --out <dir> --no-ai --fast`, lists compared with
        the same scan run from source
     c. `DataKeepr.exe ui`, then GET / and /api/scan
     d. a Jev check without a key: must name TYPESAFE_API_KEY, not an import error

The exe is not signed (SmartScreen may warn).
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist" / "DataKeepr"
SCRATCH = Path(tempfile.gettempdir()) / "datakeepr-build-check"


def build() -> Path:
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--distpath",
        str(ROOT / "dist"),
        "--workpath",
        str(ROOT / "build"),
        str(ROOT / "packaging" / "DataKeepr.spec"),
    ]
    subprocess.run(cmd, cwd=ROOT, check=True)
    exe = DIST / "DataKeepr.exe"
    if not exe.is_file():
        raise SystemExit(f"build did not produce {exe}")
    rules = DIST / "rules"
    if rules.exists():
        shutil.rmtree(rules)
    shutil.copytree(ROOT / "rules", rules)
    return exe


def clean_env() -> dict[str, str]:
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    env = {k: v for k, v in os.environ.items() if k.upper() not in {"PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"}}
    env["PATH"] = str(Path(system_root) / "System32")
    return env


def run(cmd: list[str], cwd: Path, timeout: float = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, env=clean_env(), capture_output=True, text=True, timeout=timeout, check=False)


def make_fixture(root: Path) -> Path:
    fixture = root / "fixture"
    (fixture / "notes").mkdir(parents=True)
    (fixture / "notes" / "readme.txt").write_text("TODO: buy milk\n", encoding="utf-8")
    (fixture / "notes" / "old.log").write_text("log line\n" * 50, encoding="utf-8")
    (fixture / "bin.dat").write_bytes(bytes(range(256)) * 20)
    return fixture


def summary(out: Path) -> dict:
    data = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    result = {"counts": data.get("counts"), "scan_mode": data.get("scan_mode")}
    for name in ("keep_review.md", "delete_candidates_over_90.md", "unscanned_and_errors.md"):
        report = out / name
        result[name] = report.read_text(encoding="utf-8") if report.is_file() else None
    return result


def check_help(folder: Path) -> None:
    done = run([str(folder / "DataKeepr.exe"), "help"], cwd=folder)
    if done.returncode != 0 or "usage: DataKeepr" not in done.stdout:
        raise SystemExit(f"help failed: rc={done.returncode}\n{done.stdout}\n{done.stderr}")
    print("[ok] help")


def check_scan(folder: Path, work: Path, fixture: Path) -> None:
    exe_out = work / "out-exe"
    exe = folder / "DataKeepr.exe"
    done = run([str(exe), "scan", str(fixture), "--out", str(exe_out), "--no-ai", "--fast"], cwd=folder)
    if done.returncode != 0:
        raise SystemExit(f"exe scan failed: rc={done.returncode}\n{done.stdout}\n{done.stderr}")
    src_out = work / "out-src"
    from_env = clean_env()
    from_env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + from_env["PATH"]
    done_src = subprocess.run(
        [sys.executable, "-m", "partition_auditor.cli", "scan", str(fixture), "--out", str(src_out), "--no-ai", "--fast"],
        cwd=ROOT,
        env={**from_env, "PYTHONPATH": str(ROOT / "src")},
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    if done_src.returncode != 0:
        raise SystemExit(f"source scan failed: {done_src.stderr}")
    a, b = summary(exe_out), summary(src_out)
    if a != b:
        raise SystemExit(f"exe and source scans differ: exe={a} source={b}")
    print(f"[ok] scan: {a}")


def check_ui(folder: Path, work: Path) -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    exe = folder / "DataKeepr.exe"
    out = work / "out-ui"
    proc = subprocess.Popen(
        [str(exe), "ui", "--out", str(out), "--port", str(port)],
        cwd=folder,
        env=clean_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 30
        page = None
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2) as resp:
                    page = resp.read().decode("utf-8", "replace")
                break
            except OSError:
                if proc.poll() is not None:
                    raise SystemExit(f"ui exited early: {proc.communicate()}")
                time.sleep(0.3)
        if page is None or "<title>DataKeepr</title>" not in page:
            raise SystemExit("ui page did not load")
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/scan", timeout=5) as resp:
            state = json.loads(resp.read().decode("utf-8"))
        if "state" not in state:
            raise SystemExit(f"api/scan answer unexpected: {state}")
        print(f"[ok] ui: / and /api/scan (state={state.get('state')})")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def _fake_chat_endpoint():
    """A local OpenAI-compatible stub so check_endpoint passes and check_jev is reached."""
    import http.server
    import threading

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self._answer(200, {"data": [{"id": "m1"}]})

        def do_POST(self):
            self._answer(200, {"choices": [{"message": {"content": '{"ok": true}'}}]})

        def _answer(self, code, payload):
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/v1"


def check_jev_without_key(folder: Path, work: Path, fixture: Path) -> None:
    out = work / "out-jev"
    env = clean_env()
    env.pop("TYPESAFE_API_KEY", None)
    exe = folder / "DataKeepr.exe"
    server, base = _fake_chat_endpoint()
    try:
        done = subprocess.run(
            [
                str(exe),
                "scan",
                str(fixture),
                "--out",
                str(out),
                "--base-url",
                base,
                "--folder-provider",
                "jev",
            ],
            cwd=folder,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    finally:
        server.shutdown()
        server.server_close()
    text = done.stdout + done.stderr
    if "TYPESAFE_API_KEY" not in text:
        raise SystemExit(f"jev check did not name TYPESAFE_API_KEY: rc={done.returncode}\n{text}")
    if "No module named" in text or "ImportError" in text:
        raise SystemExit(f"jev check hit an import error: {text}")
    print("[ok] jev without a key names TYPESAFE_API_KEY")


def main() -> int:
    exe = build()
    if SCRATCH.exists():
        shutil.rmtree(SCRATCH)
    SCRATCH.mkdir(parents=True)
    folder = SCRATCH / "DataKeepr"
    shutil.copytree(DIST, folder)
    work = SCRATCH / "work"
    work.mkdir()
    check_help(folder)
    fixture = make_fixture(work)
    check_scan(folder, work, fixture)
    check_ui(folder, work)
    check_jev_without_key(folder, work, fixture)
    print(f"built {exe}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
