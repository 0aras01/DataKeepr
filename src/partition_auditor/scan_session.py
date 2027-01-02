"""One scan at a time for the local UI. Output stays off the scanned disk."""

from __future__ import annotations

import sys
import threading
from dataclasses import dataclass
from pathlib import Path

from .classifier import config_from_rules, resolve_api_key
from .controller import ConsoleLog, ScanControl, run_scan
from .db import Database
from .safety import OutputInsideSource, ScanSourceError, assert_output_outside_source

_DEFAULT_SETTINGS = {
    "sha256": "lists",
    "resume": True,
    "no_ai": False,
    "base_url": "http://127.0.0.1:8888/v1",
    "model": "",
    "model_pass2": "",
    "batch_size": 10,
    "timeout": 60,
    "temperature": None,
    "temperature_pass2": None,
    "parallel_requests": 1,
    "io_workers": 4,
    "folder_provider": "chat",
    "jev_model": "",
    "jev_api_key": "",
}


class ScanRequestError(ValueError):
    """The browser asked for something the scan cannot do."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class ScanSettings:
    source: str
    output: str
    sha256: str
    resume: bool
    no_ai: bool
    base_url: str
    model: str | None
    model_pass2: str | None
    api_key: str | None
    batch_size: int
    timeout: float
    io_workers: int = 4
    temperature: float | None = None  # None = the rules default (0)
    temperature_pass2: float | None = None  # None = temperature
    parallel_requests: int = 1
    folder_provider: str = "chat"  # "jev" labels folders through the TypeSafe Jev model
    jev_model: str | None = None  # Jev model id; empty uses the rules-file default
    jev_api_key: str | None = None  # the TypeSafe key; empty = TYPESAFE_API_KEY. Never sent back to the page.

    def public(self) -> dict:
        timeout = self.timeout
        if isinstance(timeout, float) and timeout.is_integer():
            timeout = int(timeout)
        return {
            "sha256": self.sha256,
            "resume": self.resume,
            "no_ai": self.no_ai,
            "base_url": self.base_url,
            "model": self.model or "",
            "model_pass2": self.model_pass2 or "",
            "batch_size": self.batch_size,
            "timeout": timeout,
            "temperature": self.temperature,
            "temperature_pass2": self.temperature_pass2,
            "parallel_requests": self.parallel_requests,
            "io_workers": self.io_workers,
            "folder_provider": self.folder_provider,
            "jev_model": self.jev_model or "",
        }


def parse_scan_settings(body: dict, *, default_output: Path) -> ScanSettings:
    """Accept the options `partition-auditor scan` already has. Reject anything else."""
    if not isinstance(body, dict):
        raise ScanRequestError("expected a JSON object")
    source = str(body.get("source") or "").strip()
    if not source:
        raise ScanRequestError("source is required")
    output = str(body.get("output") or "").strip() or str(default_output)
    sha256 = body.get("sha256") or "lists"
    if sha256 not in {"all", "lists"}:
        raise ScanRequestError("sha256 must be 'all' or 'lists'")
    resume = _flag(body, "resume", True)
    no_ai = _flag(body, "no_ai", False)
    base_url = str(body.get("base_url") or "").strip() or _DEFAULT_SETTINGS["base_url"]
    model = _optional_text(body.get("model"))
    model_pass2 = _optional_text(body.get("model_pass2"))
    api_key = _optional_text(body.get("api_key"))
    batch_size = _integer(body, "batch_size", _DEFAULT_SETTINGS["batch_size"])
    if not 1 <= batch_size <= 50:
        raise ScanRequestError("batch_size must be from 1 to 50")
    timeout = _number(body, "timeout", 60)
    if timeout <= 0:
        raise ScanRequestError("timeout must be greater than 0")
    temperature = _number(body, "temperature", None)
    temperature_pass2 = _number(body, "temperature_pass2", None)
    for name, value in (("temperature", temperature), ("temperature_pass2", temperature_pass2)):
        if value is not None and not 0 <= value <= 2:
            raise ScanRequestError(f"{name} must be from 0 to 2")
    parallel_requests = _integer(body, "parallel_requests", _DEFAULT_SETTINGS["parallel_requests"])
    if not 1 <= parallel_requests <= 8:
        raise ScanRequestError("parallel_requests must be from 1 to 8")
    folder_provider = str(body.get("folder_provider") or _DEFAULT_SETTINGS["folder_provider"]).strip().casefold()
    if folder_provider not in {"chat", "jev"}:
        raise ScanRequestError("folder_provider must be 'chat' or 'jev'")
    jev_model = _optional_text(body.get("jev_model"))
    jev_api_key = _optional_text(body.get("jev_api_key"))
    io_workers = _integer(body, "io_workers", 4)
    if not 1 <= io_workers <= 32:
        raise ScanRequestError("io_workers must be from 1 to 32")
    try:
        assert_output_outside_source(source, output)
    except (ScanSourceError, OutputInsideSource) as exc:
        raise ScanRequestError(str(exc)) from exc
    return ScanSettings(
        source=source,
        output=output,
        sha256=str(sha256),
        resume=resume,
        no_ai=no_ai,
        base_url=base_url,
        model=model,
        model_pass2=model_pass2,
        api_key=api_key,
        batch_size=batch_size,
        timeout=timeout,
        io_workers=io_workers,
        temperature=temperature,
        temperature_pass2=temperature_pass2,
        parallel_requests=parallel_requests,
        folder_provider=folder_provider,
        jev_model=jev_model,
        jev_api_key=jev_api_key,
    )


def database_status(output: Path | str) -> dict:
    """Progress stored by an earlier scan. Does not create a database."""
    path = Path(output) / "database" / "file_audit.sqlite"
    empty = {
        "state": "idle",
        "phase": None,
        "files_processed": 0,
        "files_total": None,
        "phase_done": 0,
        "phase_total": None,
        "errors": 0,
        "error": None,
        "error_samples": [],
        "source": None,
        "current_path": None,
    }
    if not path.is_file():
        return empty
    database = Database(path)
    database.open()
    try:
        status = database.get_meta("scan_status")
        source = database.get_meta("source_root")
        files = database.count("is_dir = 0")
        errors = database.count("scan_error IS NOT NULL")
        samples = _samples(database)
        total_raw = database.get_meta("files_total")
        total = int(total_raw) if total_raw and total_raw.isdigit() else None
    finally:
        database.close()
    state = {"complete": "finished", "interrupted": "stopped", "running": "stopped"}.get(status or "", "idle")
    if not status:
        state = "idle"
    empty.update(
        state=state,
        files_processed=files,
        files_total=total,
        phase_done=files,
        phase_total=total,
        errors=errors,
        error_samples=samples,
        source=source,
    )
    return empty


class ScanSession:
    """Runs at most one scan. Pause blocks between files; stop ends it like Ctrl+C."""

    def __init__(self, runner=None, *, api_key: str | None = None) -> None:
        self._runner = runner or run_scan
        self._api_key = api_key  # `ui --api-key`: used when the page sends no key; never reported
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._control: ScanControl | None = None
        self._starting = False
        self._public = dict(_DEFAULT_SETTINGS)
        self._output: Path | None = None
        self._source: str | None = None
        self._terminal: dict | None = None

    @property
    def api_key(self) -> str | None:
        """The `ui --api-key` key, for model requests the page sends without one. Never sent to the page."""
        return self._api_key

    def start(self, settings: ScanSettings) -> dict:
        with self._lock:
            if self._alive_locked():
                raise ScanRequestError("a scan is already running", status=409)
            self._starting = True
            self._control = ScanControl()
            self._public = settings.public()
            self._output = Path(settings.output)
            self._source = settings.source
            self._terminal = None
            control = self._control
            thread = threading.Thread(
                target=self._worker,
                args=(settings, control),
                name="partition-auditor-scan",
                daemon=False,
            )
            self._thread = thread
        thread.start()
        return self.status(self._output)

    def pause(self) -> dict:
        control = self._require_active("no scan is running")
        control.request_pause()
        print("scan pause", file=sys.stderr, flush=True)
        control.wait_until_blocked()
        return self.status(self._output or Path("."))

    def continue_scan(self) -> dict:
        control = self._require_active("no scan is paused")
        if not control.request_continue():
            raise ScanRequestError("no scan is paused", status=409)
        print("scan continue", file=sys.stderr, flush=True)
        return self.status(self._output or Path("."))

    def stop(self) -> dict:
        with self._lock:
            if not self._alive_locked() or self._control is None:
                raise ScanRequestError("no scan is running", status=409)
            control = self._control
            thread = self._thread
        print("scan stop", file=sys.stderr, flush=True)
        control.request_stop()
        if thread is not None:
            thread.join()
        return self.status(self._output or Path("."))

    def shutdown(self) -> None:
        """Stop a scan still running when the page is closed. Idle is a no-op."""
        with self._lock:
            alive = self._alive_locked()
            control = self._control
            thread = self._thread
        if not alive or control is None or thread is None:
            return
        print("scan stop", file=sys.stderr, flush=True)
        control.request_stop()
        thread.join()

    def status(self, default_output: Path | str) -> dict:
        with self._lock:
            alive = self._alive_locked()
            control = self._control
            terminal = self._terminal
            output = self._output or Path(default_output)
            settings = dict(self._public)
            source = self._source
        if alive and control is not None:
            snap = control.snapshot()
            return {
                "state": "paused" if snap["blocked"] else "running",
                "phase": snap["phase"],
                "files_processed": snap["files_processed"],
                "files_total": snap["files_total"],
                "phase_done": snap["phase_done"],
                "phase_total": snap["phase_total"],
                "errors": snap["errors"],
                "error": None,
                "error_samples": snap["error_samples"],
                "source": source,
                "output": str(output),
                "current_path": snap["current_path"],
                "settings": settings,
            }
        if terminal is not None:
            return terminal
        disk = database_status(output)
        disk["output"] = str(output)
        disk["settings"] = settings
        return disk

    def _require_active(self, message: str) -> ScanControl:
        with self._lock:
            if not self._alive_locked() or self._control is None:
                raise ScanRequestError(message, status=409)
            return self._control

    def _alive_locked(self) -> bool:
        return self._starting or (self._thread is not None and self._thread.is_alive())

    def _worker(self, settings: ScanSettings, control: ScanControl) -> None:
        with self._lock:
            self._starting = False
        state = "finished"
        error = None
        try:
            kwargs = {
                "resume": settings.resume,
                "sha256_mode": settings.sha256,
                "enable_ai": not settings.no_ai,
                "ai_config": config_from_rules(
                    base_url=settings.base_url,
                    api_key=resolve_api_key(settings.api_key or self._api_key),
                    model_pass1=settings.model,
                    model_pass2=settings.model_pass2,
                    batch_size=settings.batch_size,
                    timeout=settings.timeout,
                    temperature=settings.temperature,
                    temperature_pass2=settings.temperature_pass2,
                    parallel_requests=settings.parallel_requests,
                    folder_provider=settings.folder_provider,
                    model_jev=settings.jev_model,
                    jev_api_key=settings.jev_api_key,
                ),
                "control": control,
                "log": ConsoleLog(sys.stderr),
            }
            if settings.io_workers != 4:
                kwargs["io_workers"] = settings.io_workers
            self._runner(
                settings.source,
                settings.output,
                **kwargs,
            )
        except KeyboardInterrupt:
            state = "stopped"
        except Exception as exc:  # noqa: BLE001 — a failed scan is reported; it must not kill the page
            state = "failed"
            error = str(exc)
            print(f"scan failed: {error}", file=sys.stderr, flush=True)
        finally:
            try:
                self._set_terminal(state, control, error)
            finally:
                control.finish()

    def _set_terminal(self, state: str, control: ScanControl, error: str | None) -> None:
        snap = control.snapshot()
        disk = database_status(self._output or Path("."))
        payload = {
            "state": state,
            "phase": None if state == "finished" else snap["phase"],
            "files_processed": disk["files_processed"],
            "files_total": disk.get("files_total") or snap["files_total"],
            "phase_done": disk["files_processed"],
            "phase_total": disk.get("files_total") or snap["files_total"],
            "errors": disk["errors"],
            "error": error,
            "error_samples": disk["error_samples"],
            "source": disk["source"] or self._source,
            "output": str(self._output),
            "current_path": snap["current_path"],
            "settings": dict(self._public),
        }
        with self._lock:
            self._terminal = payload


def _samples(database: Database, limit: int = 20) -> list[dict[str, str]]:
    found = []
    for rec in database.iter_files():
        if not rec.scan_error:
            continue
        found.append({"path": rec.path, "error": rec.scan_error})
        if len(found) >= limit:
            break
    return found


def _flag(body: dict, key: str, default: bool) -> bool:
    if key not in body or body[key] is None:
        return default
    value = body[key]
    if not isinstance(value, bool):
        raise ScanRequestError(f"{key} must be true or false")
    return value


def _integer(body: dict, key: str, default: int) -> int:
    if key not in body or body[key] is None or body[key] == "":
        return default
    value = body[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ScanRequestError(f"{key} must be an integer")
    return value


def _number(body: dict, key: str, default: float | None) -> float | None:
    if key not in body or body[key] is None or body[key] == "":
        return default
    value = body[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ScanRequestError(f"{key} must be a number")
    return float(value)


def _optional_text(value: object) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None
