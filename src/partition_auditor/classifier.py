"""Two-pass local classifier (FINAL_PLAN.md §8).

Talks to an OpenAI-compatible `/v1/chat/completions` endpoint. The model only
proposes. Invalid JSON, contradictions, and safety conflicts become REVIEW and
are never stored as List 2. Results are cached by (quick hash, model, prompt
version) in the scan database, which lives under the output directory.
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import http.client
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path
from typing import Any, Protocol

import yaml

from .engine import reusable_reason
from .manual_review import MANUAL_REVIEW_REASON, apply_manual_review, is_manual_review

PROMPT_VERSION = 2

CATEGORIES = frozenset(
    {
        "personal_photo",
        "personal_video",
        "document",
        "financial_document",
        "legal_document",
        "medical_document",
        "code_project",
        "design_project",
        "archive",
        "mail_store",
        "database",
        "app_data",
        "game_save",
        "browser_profile",
        "download",
        "system",
        "cache",
        "unknown",
    }
)
VERDICTS = frozenset({"KEEP", "DELETE", "REVIEW"})
CONTENT_READ = frozenset({"full", "partial", "metadata_only"})
ORIGINS = frozenset(
    {
        "probably_user_document",
        "probably_download",
        "probably_system",
        "probably_cache",
        "unknown",
    }
)
# Only decision fields are mandatory. Cosmetic fields are filled with defaults
# (fill_defaults) so a usable verdict is never discarded over a missing summary.
_REQUIRED = (
    "path",
    "category",
    "contains_personal_data",
    "contains_financial_or_legal_information",
    "contains_unique_user_content",
    "verdict",
    "confidence",
    "uncertainties",
)
_OPTIONAL_DEFAULTS = {
    "detected_type": "",
    "language": "",
    "summary": "",
    "reasons": [],
    "origin_assessment": "unknown",
    "content_read": "metadata_only",
    "future_value": 5,
    "reusability": 5,
}
# Keys that only exist on the input file context: their presence without a
# verdict means the model echoed the prompt instead of classifying.
_ECHO_MARKERS = ("size", "mtime", "extension", "content_sample", "sibling_folder")
_SKIP_AI_ERRORS = {
    "UNSCANNED_ACCESS_DENIED",
    "UNSCANNED_READ_ERROR",
    "UNSCANNED_ENCRYPTED",
    "UNSCANNED_UNSUPPORTED",
    "UNSCANNED_REPARSE_POINT",
    "RECYCLE_BIN",
}
_FEW_SHOT = """
Example KEEP. A PDF named umowa.pdf with Polish contract text, ZoneId unset:
{"path":"D:\\\\Users\\\\Jan\\\\Documents\\\\umowa.pdf","detected_type":"PDF","language":"pl","category":"legal_document","summary":"Service contract.","contains_personal_data":true,"contains_financial_or_legal_information":true,"contains_unique_user_content":true,"origin_assessment":"probably_user_document","content_read":"full","verdict":"KEEP","confidence":0.96,"future_value":9,"reusability":8,"reasons":["Contract terms."],"uncertainties":[]}
Example REVIEW. An extension that does not match the bytes, no readable text:
{"path":"D:\\\\Users\\\\Jan\\\\Downloads\\\\notes.txt","detected_type":"JPEG","language":"","category":"unknown","summary":"Name says text, bytes are a JPEG.","contains_personal_data":false,"contains_financial_or_legal_information":false,"contains_unique_user_content":false,"origin_assessment":"unknown","content_read":"metadata_only","verdict":"REVIEW","confidence":0.4,"future_value":3,"reusability":2,"reasons":["Extension does not match content."],"uncertainties":["Could be a personal photo renamed."]}
"""


class LLMUnreachable(RuntimeError):
    """The model endpoint could not be reached. With AI enabled the scan fails.

    `retry_after` is the wait in seconds that a busy server asked for (HTTP 429/503), if any.
    """

    def __init__(self, message: str = "", *, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class LLMRequestRejected(LLMUnreachable):
    """The server answered but refused this request (HTTP 400/413/422, e.g. a batch
    longer than the model context). Sending the same request again cannot help, so
    the batch is split and a file that is still refused is marked invalid (REVIEW)."""


class LLMTimeout(LLMUnreachable):
    """The server took the request but did not answer within the timeout. A slow
    model may answer a smaller batch in time, so the batch is split first; a single
    file that still times out stops the scan like an unreachable endpoint."""


class _Rejected:
    """Placeholder result for a file whose single-file request was refused."""

    def __init__(self, reason: str) -> None:
        self.reason = reason


_REJECTED_STATUS = frozenset({400, 413, 422})
_LOOPBACK_HOSTS = frozenset({"localhost", "::1"})


class ChatClient(Protocol):
    def complete(self, *, model: str, messages: list[dict[str, str]], timeout: float) -> str: ...


@dataclass
class RequestStats:
    """Every request the scan sends, retries and split batches included. Safe across threads."""

    phase: str = ""
    requests: int = 0
    seconds: float = 0.0
    slowest_s: float = 0.0
    failed: dict[str, int] = field(default_factory=dict)
    by_model: dict[str, int] = field(default_factory=dict)
    by_phase: dict[str, int] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def add(self, model: str, elapsed: float, failure: str | None) -> None:
        with self._lock:
            self.requests += 1
            self.seconds += elapsed
            self.slowest_s = max(self.slowest_s, elapsed)
            self.by_model[model] = self.by_model.get(model, 0) + 1
            self.by_phase[self.phase] = self.by_phase.get(self.phase, 0) + 1
            if failure:
                self.failed[failure] = self.failed.get(failure, 0) + 1

    def public(self) -> dict:
        with self._lock:
            return {
                "requests": self.requests,
                "seconds": round(self.seconds, 2),
                "slowest_s": round(self.slowest_s, 2),
                "failed": dict(self.failed),
                "by_model": dict(self.by_model),
                "by_phase": dict(self.by_phase),
            }


class MeasuredClient:
    """A chat client that reports each request to `stats`."""

    def __init__(self, client: ChatClient, stats: RequestStats) -> None:
        self._client = client
        self._stats = stats

    def complete(self, *, model: str, messages: list[dict[str, str]], timeout: float) -> str:
        started = time.perf_counter()
        failure = None
        try:
            return self._client.complete(model=model, messages=messages, timeout=timeout)
        except LLMUnreachable as exc:
            failure = type(exc).__name__
            raise
        finally:
            self._stats.add(model, time.perf_counter() - started, failure)


@dataclass
class ClassifierConfig:
    base_url: str = "http://127.0.0.1:8888/v1"
    api_key: str = ""
    model_pass1: str = "qwen3-4b"
    model_pass2: str = "qwen3-8b"
    batch_size: int = 10
    timeout: float = 60.0
    temperature: float = 0.0
    temperature_pass2: float | None = None  # None = temperature
    max_retries: int = 2
    retry_backoff: float = 1.0
    retry_batch_size: int = 5
    pass1_keep: float = 0.85
    pass1_delete: float = 0.95
    prompt_version: int = PROMPT_VERSION
    endpoint_attempts: int = 3
    parallel_requests: int = 1  # model requests in flight at once; 1 = one after another
    folder_provider: str = "chat"  # "jev" labels folders through the TypeSafe Jev model (jev.py)
    model_jev: str = "jev-latest"  # Jev model id; TYPESAFE_API_KEY must be set
    jev_api_key: str | None = None  # the TypeSafe key; None = TYPESAFE_API_KEY. Never reported.

    def __post_init__(self) -> None:
        self.batch_size = min(50, max(1, int(self.batch_size)))
        self.timeout = float(self.timeout)
        self.temperature = float(self.temperature)
        if self.temperature_pass2 is not None:
            self.temperature_pass2 = float(self.temperature_pass2)
        self.max_retries = max(0, int(self.max_retries))
        self.retry_backoff = max(0.0, float(self.retry_backoff))
        self.retry_batch_size = min(50, max(1, int(self.retry_batch_size)))
        self.endpoint_attempts = max(1, int(self.endpoint_attempts))
        self.parallel_requests = min(8, max(1, int(self.parallel_requests)))
        self.folder_provider = str(self.folder_provider or "chat").strip().casefold()
        if self.folder_provider not in {"chat", "jev"}:
            raise ValueError("folder_provider must be 'chat' or 'jev'")
        self.model_jev = str(self.model_jev or "jev-latest").strip()

    def pass2_temperature_applies(self, model: str) -> bool:
        # ponytail: chosen by model id, so one model shared by both passes gets --temperature.
        return self.temperature_pass2 is not None and model == self.model_pass2 != self.model_pass1

    def temperature_for(self, model: str) -> float:
        """The pass-2 model (pass 2 and the folder pass) may need its own temperature."""
        return self.temperature_pass2 if self.pass2_temperature_applies(model) else self.temperature


def default_rules_file() -> Path:
    return Path(__file__).resolve().parents[2] / "rules" / "decision_rules.yaml"


def config_from_rules(path: Path | None = None, **overrides: Any) -> ClassifierConfig:
    """Thresholds and saved models come from rules/decision_rules.yaml. CLI values override them."""
    rules = path or default_rules_file()
    data = yaml.safe_load(rules.read_text(encoding="utf-8")) or {}
    saved_models = data.get("models") or {}
    config = ClassifierConfig(
        pass1_keep=float(data.get("pass1_confident_keep", 0.85)),
        pass1_delete=float(data.get("pass1_confident_delete", 0.95)),
        model_pass1=str(saved_models.get("pass1") or ClassifierConfig.model_pass1).strip(),
        model_pass2=str(saved_models.get("pass2") or ClassifierConfig.model_pass2).strip(),
        folder_provider=str(data.get("folder_provider") or ClassifierConfig.folder_provider).strip(),
        model_jev=str(saved_models.get("jev") or ClassifierConfig.model_jev).strip(),
    )
    for key, value in overrides.items():
        if value is not None:
            setattr(config, key, value)
    config.__post_init__()
    return config


def resolve_api_key(explicit: str | None = None) -> str:
    """`--api-key`, then PARTITION_AUDITOR_API_KEY, then an Unsloth Studio key file."""
    if explicit:
        return explicit.strip()
    env = os.environ.get("PARTITION_AUDITOR_API_KEY", "").strip()
    if env:
        return env
    home = Path.home()
    for candidate in (
        home / ".unsloth" / "api_key",
        home / ".cache" / "unsloth" / "api_key",
        home / "AppData" / "Local" / "unsloth" / "api_key",
    ):
        try:
            if candidate.is_file():
                return candidate.read_text(encoding="utf-8").strip()
        except OSError:
            continue
    return ""


class UrllibChatClient:
    """stdlib HTTP client. Sends no body except the prompt. Does not touch the source tree."""

    def __init__(self, config: ClassifierConfig) -> None:
        self._config = config
        self._json_mode = True

    def complete(self, *, model: str, messages: list[dict[str, str]], timeout: float) -> str:
        return self._send(model, messages, timeout, json_mode=self._json_mode)

    def _send(self, model: str, messages: list[dict[str, str]], timeout: float, *, json_mode: bool) -> str:
        url = self._config.base_url.rstrip("/") + "/chat/completions"
        body: dict[str, Any] = {"model": model, "temperature": self._config.temperature_for(model), "messages": messages}
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        data = json.dumps(body).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self._config.api_key:
            headers["Authorization"] = f"Bearer {self._config.api_key}"
        request = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with _open(request, timeout=timeout) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = _http_error_detail(exc)
            if json_mode and exc.code in (400, 404, 422, 501):
                # Server may not support response_format; retry without it once. Only an answer
                # proves that, so JSON mode goes off after the retry returns: a retry refused too
                # (e.g. a batch longer than the context) keeps it, and no thread flips it back.
                text = self._send(model, messages, timeout, json_mode=False)
                self._json_mode = False
                return text
            if exc.code in _REJECTED_STATUS:
                raise LLMRequestRejected(detail) from exc
            raise LLMUnreachable(detail, retry_after=_retry_after(exc)) from exc
        except TimeoutError as exc:
            # Raised while waiting for the answer (a failed connect arrives as URLError),
            # so the server is up but slower than the timeout for this request.
            raise LLMTimeout(f"no answer within {timeout:g} s") from exc
        except (urllib.error.URLError, http.client.HTTPException, ValueError, OSError) as exc:
            # ValueError covers JSONDecodeError and UnicodeDecodeError; HTTPException
            # covers a server that dies mid-response (IncompleteRead).
            raise LLMUnreachable(str(exc) or type(exc).__name__) from exc
        try:
            return str(payload["choices"][0]["message"]["content"])
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMUnreachable("chat completion response has no message content") from exc


def _open(request: urllib.request.Request, *, timeout: float):
    """urlopen, except that a loopback endpoint never goes through HTTP(S)_PROXY.

    urllib applies proxy variables to 127.0.0.1 unless NO_PROXY names it literally
    (CIDR entries such as 127.0.0.0/8 are not understood), so a local model server
    would be reached through a corporate proxy and look unreachable.
    """
    host = (urllib.parse.urlsplit(request.full_url).hostname or "").casefold()
    if host in _LOOPBACK_HOSTS or host.startswith("127."):
        return _DIRECT_OPENER.open(request, timeout=timeout)
    return urllib.request.urlopen(request, timeout=timeout)


_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http_error_detail(exc: urllib.error.HTTPError) -> str:
    """'HTTP Error 400: Bad Request — <start of the server's message>'. Closes the response."""
    try:
        body = exc.read(500) or b""
    except Exception:  # noqa: BLE001 — the body is only a hint for the error message
        body = b""
    with contextlib.suppress(Exception):
        exc.close()
    hint = body.decode("utf-8", "replace").strip() if isinstance(body, bytes) else ""
    return f"{exc} — {hint[:300]}" if hint else str(exc)


def _retry_after(exc: urllib.error.HTTPError) -> float | None:
    """Seconds a busy server (HTTP 429/503) asks to wait before the next request. An HTTP date is ignored."""
    if exc.code not in (429, 503) or not exc.headers:
        return None
    value = str(exc.headers.get("Retry-After") or "").strip()
    return float(value) if value.isascii() and value.isdigit() else None


def parse_model_list(payload: Any) -> list[str]:
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, list):
        return []
    return [str(item["id"]) for item in data if isinstance(item, dict) and item.get("id")]


def list_models(config: ClassifierConfig, *, timeout: float | None = None) -> list[str]:
    url = config.base_url.rstrip("/") + "/models"
    headers = {}
    if config.api_key:
        headers["Authorization"] = f"Bearer {config.api_key}"
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with _open(request, timeout=timeout or config.timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise LLMUnreachable(_http_error_detail(exc)) from exc
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, ValueError, OSError) as exc:
        raise LLMUnreachable(str(exc) or type(exc).__name__) from exc
    return parse_model_list(payload)


def check_endpoint(config: ClassifierConfig, *, attempts: int | None = None, client=None) -> None:
    """Confirm the model server answers before a scan touches the disk.

    Up to `endpoint_attempts` (3) tries with exponential backoff. When every try
    fails the scan stops with LLMUnreachable instead of running without AI.
    With `client`, each model then gets one short request with the scan's settings.
    """
    tries = max(1, int(attempts if attempts is not None else config.endpoint_attempts))
    last = "no response"
    for attempt in range(tries):
        try:
            list_models(config, timeout=min(config.timeout, 15.0))
            break
        except LLMUnreachable as exc:
            last = str(exc) or "unreachable"
            if attempt + 1 < tries and config.retry_backoff > 0:
                time.sleep(config.retry_backoff * (2**attempt))
    else:
        raise LLMUnreachable(
            f"model endpoint {config.base_url} is unreachable after {tries} attempts: {last}. "
            "Start the model server or rerun with --no-ai to scan without AI."
        )
    if client is not None:
        _check_models_answer(config, client)


def _check_models_answer(config: ClassifierConfig, client) -> None:
    """A model that refuses the request itself (unknown id, or a setting such as
    a temperature that it does not support) would refuse every batch, and each file
    would end up REVIEW after the walk. Stop now with the server's own message."""
    probe = [{"role": "user", "content": 'Reply with the JSON object {"ok": true}.'}]
    for model in dict.fromkeys((config.model_pass1, config.model_pass2)):
        try:
            client.complete(model=model, messages=probe, timeout=config.timeout)
        except LLMTimeout:
            continue  # A model that is still loading; the batch retries handle a slow answer.
        except LLMUnreachable as exc:
            setting = "--temperature-pass2" if config.pass2_temperature_applies(model) else "--temperature"
            raise LLMUnreachable(
                f"model '{model}' at {config.base_url} refused a test request: {exc}. "
                f"The scan sends this model temperature {config.temperature_for(model):g} and asks for JSON; "
                f"choose a model that accepts that, or change {setting}."
            ) from exc


def validate_response(payload: Any, expected_path: str) -> list[str]:
    """Return human-readable errors. An empty list means the object is acceptable.

    Only decision fields are required; optional schema fields are checked when
    present and completed later by fill_defaults.
    """
    if not isinstance(payload, dict):
        return ["response item is not an object"]
    if "verdict" not in payload and any(key in payload for key in _ECHO_MARKERS):
        return ["model echoed the input file context instead of a classification"]
    errors: list[str] = []
    for key in _REQUIRED:
        if key not in payload:
            errors.append(f"missing {key}")
    if errors:
        return errors
    if payload["path"] != expected_path:
        errors.append("path does not match the file that was sent")
    # The model can put any JSON value anywhere: check the type before testing set
    # membership, or a list/dict value raises TypeError and aborts the scan.
    if not _member(payload["category"], CATEGORIES):
        errors.append("category is not in the allowed set")
    if not _member(payload["verdict"], VERDICTS):
        errors.append("verdict must be KEEP, DELETE or REVIEW")
    # Optional cosmetic fields may be null (small models answer `"language": null`
    # for images without text); fill_defaults replaces null with the default.
    if payload.get("content_read") is not None and not _member(payload["content_read"], CONTENT_READ):
        errors.append("content_read must be full, partial or metadata_only")
    if payload.get("origin_assessment") is not None and not _member(payload["origin_assessment"], ORIGINS):
        errors.append("origin_assessment is not in the allowed set")
    if payload.get("language") is not None and not isinstance(payload["language"], str):
        errors.append("language must be a string")
    if payload.get("summary") is not None and not isinstance(payload["summary"], str):
        errors.append("summary must be a string")
    confidence = payload["confidence"]
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= float(confidence) <= 1:
        errors.append("confidence must be a number from 0 to 1")
    for name in ("future_value", "reusability"):
        value = payload.get(name)
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10:
            errors.append(f"{name} must be an integer from 0 to 10")
    for name in ("reasons", "uncertainties"):
        value = payload.get(name)
        if value is None:
            continue
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            errors.append(f"{name} must be a list of strings")
    for name in (
        "contains_personal_data",
        "contains_financial_or_legal_information",
        "contains_unique_user_content",
    ):
        if not isinstance(payload[name], bool):
            errors.append(f"{name} must be a boolean")
    if errors:
        return errors
    personal = (
        payload["contains_personal_data"]
        or payload["contains_financial_or_legal_information"]
        or payload["contains_unique_user_content"]
    )
    if payload["verdict"] == "DELETE" and (personal or payload["uncertainties"]):
        errors.append("DELETE contradicts personal data, unique content or uncertainties")
    if payload["verdict"] == "DELETE" and not any(
        isinstance(item, str) and item.strip() for item in (payload.get("reasons") or [])
    ):
        # List 2 needs recorded evidence (FINAL_PLAN §9.3.7): reasons are not cosmetic
        # for a DELETE, and a placeholder must never stand in for them.
        errors.append("DELETE needs at least one reason")
    return errors


def _member(value: Any, allowed: frozenset[str]) -> bool:
    return isinstance(value, str) and value in allowed


def fill_defaults(payload: dict, rec=None) -> dict:
    """Complete optional schema fields so a usable decision is never discarded.

    Only applied to payloads that passed validate_response, so reasons is a list
    of strings or missing here; the join below still tolerates anything.
    """
    filled = dict(payload)
    for key, default in _OPTIONAL_DEFAULTS.items():
        if filled.get(key) is None:
            filled[key] = list(default) if isinstance(default, list) else default
    if filled.get("uncertainties") is None:
        filled["uncertainties"] = []
    if not filled.get("detected_type") and rec is not None:
        filled["detected_type"] = (rec.magic_type or rec.ext or "").upper()
    if not filled.get("reasons"):
        summary = filled.get("summary")
        filled["reasons"] = [summary.strip()] if isinstance(summary, str) and summary.strip() else [
            "model provided no reason"
        ]
    if not isinstance(filled.get("summary"), str) or not filled["summary"].strip():
        reasons = filled["reasons"] if isinstance(filled["reasons"], list) else [filled["reasons"]]
        filled["summary"] = "; ".join(str(item) for item in reasons)
    return filled


def sibling_summaries(records) -> dict[str, str]:
    """Extension counts for each folder, used as the prompt's sibling context."""
    counts: dict[str, Counter] = {}
    for rec in records:
        if rec.is_dir:
            continue
        parent = rec.rel_path.rsplit("/", 1)[0] if "/" in rec.rel_path else ""
        counts.setdefault(parent, Counter())[rec.ext or "(none)"] += 1
    return {
        folder: ", ".join(f"{count} .{ext}" for ext, count in counter.most_common(6))
        for folder, counter in counts.items()
    }


def build_messages(records, *, pass_no: int, siblings: dict[str, str]) -> list[dict[str, str]]:
    system = (
        "You are the classifier for Partition Auditor, a read-only audit of an old Windows disk. "
        "Rescuing personal data comes first. When the evidence is ambiguous, verdict is REVIEW, never DELETE. "
        "DELETE is only for files you are sure contain no personal or unique data. "
        'Reply with one JSON object and no markdown: {"results": [ ... ]}. '
        "Each result uses exactly the keys in the schema. "
        "category is one of: " + ", ".join(sorted(CATEGORIES)) + ". "
        "verdict is KEEP, DELETE or REVIEW. confidence is 0 to 1. "
        "future_value and reusability are integers 0 to 10. "
        "content_read is full, partial or metadata_only. "
        "origin_assessment is one of: " + ", ".join(sorted(ORIGINS)) + ". "
        "Do not invent file paths. Use the path string you were given. "
        "KEEP is only for private, unique user files. Anything that can be downloaded or "
        "installed again (category system, cache or download) must not be KEEP. "
        "When a file is hard to classify, use the sibling_folder and parent_folder context "
        "and decide consistently with the neighbouring files. "
        "folder_role describes the file's folder as a whole and ancestor_roles the folders above it: "
        "use them to tell the owner's unique data from content that can be installed, downloaded or "
        "built again, but judge this file on its own evidence. named_unique means the folder review "
        "named this file as unique user data. "
        "Files in a Downloads folder can still be personal or unique — look for personal "
        "signals before proposing DELETE, and use REVIEW when unsure. "
        "contains_personal_data, contains_financial_or_legal_information or contains_unique_user_content "
        "must be false, and uncertainties must be empty, whenever verdict is DELETE. "
        "Every result must be a new JSON object with the schema keys — never echo the input file object."
    )
    system += " Use the examples.\n" + _FEW_SHOT
    if pass_no == 2:
        system += " This is pass 2: the first pass was uncertain. Look harder at the content sample and context."
    body = {"files": [_file_context(rec, siblings) for rec in records]}
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": json.dumps(body, ensure_ascii=False)},
    ]


def _file_context(rec, siblings: dict[str, str]) -> dict[str, Any]:
    parent = rec.rel_path.rsplit("/", 1)[0] if "/" in rec.rel_path else ""
    grand = parent.rsplit("/", 1)[0] if "/" in parent else ""
    sample = (rec.content_sample or "")[:2000]
    return {
        "path": rec.path,
        "name": rec.name,
        "extension": rec.ext,
        "size": rec.size,
        "mtime": rec.mtime,
        "ctime": rec.ctime,
        "magic_type": rec.magic_type,
        "extension_mismatch": rec.ext_mismatch,
        "zone_id": rec.zone_id,
        "zone_host": rec.zone_host,
        "owner_sid": rec.owner_sid,
        "language": rec.language,
        "extraction_status": rec.extraction_status,
        "summary": rec.summary,
        "content_sample": sample,
        "evidence": {
            key: rec.evidence.get(key)
            for key in ("title", "author", "camera_make", "camera_model", "profile_kind", "archive_entries")
            if key in rec.evidence
        },
        "sibling_folder": siblings.get(parent, ""),
        "parent_folder": siblings.get(grand, ""),
        "folder_role": rec.evidence.get("folder_role"),
        "ancestor_roles": rec.evidence.get("ancestor_roles") or [],
    }


def parse_results(text: str) -> tuple[dict[str, dict], str | None]:
    raw = text.strip()
    if raw.startswith("```"):
        raw = raw.split("\n", 1)[-1]
        raw = raw.rsplit("```", 1)[0]
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        return {}, f"invalid JSON: {exc}"
    if isinstance(payload, dict) and isinstance(payload.get("results"), list):
        items = payload["results"]
    elif isinstance(payload, dict) and "path" in payload:
        items = [payload]
    elif isinstance(payload, list):
        items = payload
    else:
        return {}, "JSON must be an object with a results array"
    found: dict[str, dict] = {}
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("path"), str):
            found[item["path"]] = item
    return found, None


def blocked_delete(record, payload: dict) -> bool:
    """A model DELETE that a safety rule must not turn into List 2."""
    if is_manual_review(record.ext, record.magic_type):
        return True
    if record.ext_mismatch:
        return True
    if record.extraction_status == "failed":
        return True
    if record.scan_error:
        return True
    return bool(payload.get("uncertainties"))


def classify_records(
    db,
    config: ClassifierConfig,
    client: ChatClient,
    *,
    output: Path | None = None,
    on_progress=None,
    skip_paths: frozenset[str] | set[str] = frozenset(),
) -> Path | None:
    """Classify pending files. Manual-review formats never call the model and never get list 2.
    `skip_paths` are files the engine decides by rule; they are never sent to the model.

    `on_progress(done, total[, current])` is called at the start and after each model batch
    with the number of files finished in the pass that is running; `current` names the
    batch about to be sent.
    """
    if on_progress is not None:
        on_progress(0, 0)
    records = list(db.iter_files())
    siblings = sibling_summaries(records)
    for rec in records:
        if rec.is_dir or not is_manual_review(rec.ext, rec.magic_type):
            continue
        apply_manual_review(rec)
        db.upsert_file(rec)
    pending = [rec for rec in records if rec.path not in skip_paths and _needs_model(rec, config)]
    uncertain = _run_pass(
        db, pending, config, client, siblings, pass_no=1, model=config.model_pass1, on_progress=on_progress
    )
    if uncertain:
        _run_pass(
            db, uncertain, config, client, siblings, pass_no=2, model=config.model_pass2, on_progress=on_progress
        )
    for rec in db.iter_files():
        if not rec.is_dir and is_manual_review(rec.ext, rec.magic_type):
            apply_manual_review(rec)
            if rec.list_ == "2" or rec.verdict == "DELETE":
                rec.verdict = "REVIEW"
                rec.list_ = "1"
            db.upsert_file(rec)
    if output is None:
        return None
    return _write_report(db, output)


def wants_model(rec) -> bool:
    """Files the model is asked about at all, before checking for a finished answer."""
    if rec.is_dir or rec.is_reparse_point:
        return False
    if rec.scan_error in _SKIP_AI_ERRORS:
        return False
    if rec.magic_type in {"pe", "elf"} or rec.ext in {"exe", "dll", "sys"}:
        return False
    return not is_manual_review(rec.ext, rec.magic_type)


def _needs_model(rec, config: ClassifierConfig) -> bool:
    return wants_model(rec) and not _already_complete(rec, config)


def _already_complete(rec, config: ClassifierConfig) -> bool:
    ai = rec.ai or {}
    if not ai.get("complete") or ai.get("error"):
        return False
    if ai.get("prompt_version") != config.prompt_version:
        return False
    return not rec.quick_hash or ai.get("quick_hash") == rec.quick_hash


def _input_key(rec, siblings: dict[str, str], pass_no: int) -> str:
    """Cache key: everything the model is shown about this file, so a new scan never gets a stale answer.

    Built before the model answers: the answer overwrites summary and language, which the pass-2 key then includes.
    """
    shown = json.dumps({"pass": pass_no, "file": _file_context(rec, siblings)}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha1(shown.encode("utf-8")).hexdigest()


def _in_order(ask, batches, workers: int):
    """Yield (batch, result) in batch order; result() returns the answer or raises.

    With workers > 1 that many requests run ahead in threads. The threads only ask the
    model; the caller alone writes the database. Closing the generator cancels batches
    not yet sent; requests already running end on their own timeout and are dropped.
    """
    if workers <= 1:
        for batch in batches:
            yield batch, functools.partial(ask, batch)
        return
    # ponytail: pool threads are not daemons, so a Ctrl+C exit waits for requests in flight (at most
    # --timeout); daemon threads per request if that wait matters.
    pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="model-request")
    try:
        upcoming = iter(batches)
        pending = deque((batch, pool.submit(ask, batch)) for batch in islice(upcoming, workers))
        while pending:
            batch, future = pending.popleft()
            pending.extend((more, pool.submit(ask, more)) for more in islice(upcoming, 1))
            yield batch, future.result
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _run_pass(db, records, config, client, siblings, *, pass_no: int, model: str, on_progress=None) -> list:
    """Return files that still need the other pass. Unreachable stops this pass."""
    uncertain: list = []
    queue = []
    total = len(records)
    done = 0
    keys = {rec.path: _input_key(rec, siblings, pass_no) for rec in records}
    for rec in records:
        cached = db.get_ai_cache(keys[rec.path], model, config.prompt_version)
        if not isinstance(cached, dict):
            queue.append(rec)
            continue
        complete = _finished(rec, cached, pass_no, config)
        if _apply_payload(rec, cached, model, pass_no, config, complete=complete):
            db.upsert_file(rec)
            done += 1
            if not rec.ai.get("complete"):
                uncertain.append(rec)
        else:
            queue.append(rec)
    if on_progress is not None:
        on_progress(done, total)
    batches = list(_chunks(queue, config.batch_size))
    ask = functools.partial(_ask, model=model, pass_no=pass_no, config=config, client=client, siblings=siblings)
    with contextlib.closing(_in_order(ask, batches, config.parallel_requests)) as answers:
        for batch, result in answers:
            if on_progress is not None:
                more = len(batch) - 1
                on_progress(done, total, batch[0].path + (f" (+{more} more in this batch)" if more else ""))
            parsed = result()
            if parsed is None:
                tried = config.max_retries + 1
                raise LLMUnreachable(
                    f"model endpoint did not answer after {tried} attempts (pass {pass_no}, model {model}); "
                    f"{total - done} of {total} files are left unclassified — run the scan again to resume, "
                    "or rerun with --no-ai to scan without AI. A model server that is up but slow needs "
                    "a longer --timeout."
                )
            for rec in batch:
                payload = parsed.get(rec.path)
                if isinstance(payload, _Rejected):
                    errors = [f"model server refused the request: {payload.reason}"]
                    payload = None
                else:
                    errors = validate_response(payload, rec.path)
                complete = bool(errors) or pass_no == 2 or _finished(rec, payload, pass_no, config)
                _apply_payload(rec, payload, model, pass_no, config, complete=complete, errors=errors)
                if payload is not None and not errors:
                    db.put_ai_cache(keys[rec.path], model, config.prompt_version, rec.ai["result"])
                db.upsert_file(rec)
                if not rec.ai.get("complete"):
                    uncertain.append(rec)
            done += len(batch)
    if on_progress is not None:
        on_progress(done, total)
    return uncertain


def _finished(rec, payload, pass_no: int, config: ClassifierConfig) -> bool:
    if pass_no == 2 or not isinstance(payload, dict):
        return pass_no == 2
    errors = validate_response(payload, rec.path)
    if errors:
        return True
    verdict = payload["verdict"]
    confidence = float(payload["confidence"])
    if verdict == "KEEP" and reusable_reason(payload):
        # The engine turns a reusable KEEP into a delete candidate, so pass 1 may only
        # finish it on the same terms as a DELETE; otherwise pass 2 gets a say.
        verdict = "DELETE"
    if verdict == "KEEP" and confidence >= config.pass1_keep and not payload["uncertainties"]:
        return True
    return bool(
        verdict == "DELETE"
        and confidence >= config.pass1_delete
        and not payload["uncertainties"]
        and not blocked_delete(rec, payload)
    )


def _ask(batch, model, pass_no, config, client, siblings) -> dict[str, dict] | None:
    """Ask the model; retry invalid or refused batches in smaller chunks. None = unreachable.

    A request the server refuses (HTTP 400/413/422, e.g. longer than the context) or
    does not answer in time is split down to single files. A file that is still
    refused maps to a _Rejected placeholder so the caller marks it invalid instead of
    aborting the whole scan; a single file that still times out is unreachable (None).
    """
    try:
        parsed = _ask_attempts(batch, model, pass_no, config, client, siblings)
    except (LLMRequestRejected, LLMTimeout) as exc:
        return _ask_split(batch, model, pass_no, config, client, siblings, reason=str(exc))
    if parsed is None:
        return None
    if len(batch) > config.retry_batch_size and any(
        validate_response(parsed.get(rec.path), rec.path) for rec in batch
    ):
        # Small models often fail on big batches; give each file a smaller context.
        for chunk in _chunks(batch, config.retry_batch_size):
            try:
                sub = _ask_attempts(chunk, model, pass_no, config, client, siblings)
            except (LLMRequestRejected, LLMTimeout):
                continue  # keep the first answers; those files stay invalid (REVIEW)
            if sub is None:
                return None
            for path, item in sub.items():
                if validate_response(parsed.get(path), path):
                    parsed[path] = item
    return parsed


def _ask_split(batch, model, pass_no, config, client, siblings, *, reason: str) -> dict | None:
    if len(batch) == 1:
        return {batch[0].path: _Rejected(reason)}
    size = config.retry_batch_size if len(batch) > config.retry_batch_size else 1
    merged: dict = {}
    for chunk in _chunks(batch, size):
        sub = _ask(chunk, model, pass_no, config, client, siblings)
        if sub is None:
            return None
        merged.update(sub)
    return merged


def _ask_attempts(batch, model, pass_no, config, client, siblings) -> dict[str, dict] | None:
    messages = build_messages(batch, pass_no=pass_no, siblings=siblings)
    last: dict[str, dict] = {}
    attempts = config.max_retries + 1
    for attempt in range(attempts):
        try:
            text = client.complete(model=model, messages=messages, timeout=config.timeout)
        except LLMUnreachable as exc:
            if isinstance(exc, LLMRequestRejected) or (isinstance(exc, LLMTimeout) and len(batch) > 1):
                raise  # the same request would fail again; the caller splits it
            if attempt + 1 >= attempts:
                return None
            back_off(config, attempt, exc)
            continue
        parsed, error = parse_results(text)
        if error:
            continue
        last = parsed
        if all(not validate_response(parsed.get(rec.path), rec.path) for rec in batch):
            return parsed
    return last


def back_off(config: ClassifierConfig, attempt: int, exc: LLMUnreachable) -> None:
    """Wait before the next attempt: the exponential back-off, or longer when a busy server asked (at most 60 s)."""
    wait = config.retry_backoff * (2**attempt)
    if exc.retry_after:
        wait = max(wait, min(exc.retry_after, 60.0))
    if wait > 0:
        time.sleep(wait)


def _apply_payload(rec, payload, model, pass_no, config, *, complete: bool, errors: list[str] | None = None) -> bool:
    if errors is None:
        errors = validate_response(payload, rec.path) if payload is not None else ["missing result"]
    if isinstance(payload, dict) and not errors:
        payload = fill_defaults(payload, rec)
    rec.ai = {
        "prompt_version": config.prompt_version,
        "pass": pass_no,
        "model": model,
        "quick_hash": rec.quick_hash,
        "valid": not errors,
        "validation_errors": errors,
        "result": payload,
        "error": None,
        "complete": complete,
    }
    if errors or not isinstance(payload, dict):
        rec.verdict = "REVIEW"
        rec.list_ = "1"
        rec.subcategory = "REVIEW_POSSIBLE_VALUE"
        rec.confidence = None
        rec.reasons = ["AI response failed validation"]
        rec.ai["complete"] = True
        return True
    rec.category = payload["category"]
    rec.summary = payload["summary"]
    if payload.get("language"):
        rec.language = payload["language"]
    rec.confidence = float(payload["confidence"])
    rec.reasons = list(payload["reasons"])
    if payload["verdict"] == "DELETE" and blocked_delete(rec, payload):
        rec.verdict = "REVIEW"
        rec.list_ = "1"
        rec.subcategory = "REVIEW_POSSIBLE_VALUE"
        rec.reasons = [*rec.reasons, "safety rule blocks DELETE"]
        rec.ai["overridden"] = "safety"
    elif payload["verdict"] == "DELETE":
        rec.verdict = "DELETE"
        rec.list_ = None
        rec.subcategory = None
    elif payload["verdict"] == "KEEP":
        rec.verdict = "KEEP"
        rec.list_ = "1"
        rec.subcategory = "KEEP_HIGH_VALUE" if rec.confidence >= 0.9 else "REVIEW_POSSIBLE_VALUE"
    else:
        rec.verdict = "REVIEW"
        rec.list_ = "1"
        rec.subcategory = "REVIEW_POSSIBLE_VALUE"
    return True


def _chunks(items, size: int):
    for start in range(0, len(items), size):
        yield items[start : start + size]


def _write_report(db, output: Path) -> Path:
    path = output / "classification.md"
    lines = [
        "# Classification",
        "",
        (
            "The model proposes. List 2 is not assigned here: a DELETE verdict is only a proposal "
            "until the decision engine checks every safety rule. "
            f"Manual-review formats stay on List 1 with `{MANUAL_REVIEW_REASON}`."
        ),
        "",
        "| Path | Verdict | List | Confidence | Reason |",
        "| --- | --- | --- | --- | --- |",
    ]
    judged = db.get_meta("folders_judged")
    if judged is not None:
        with_role = db.get_meta("folders_with_role") or "0"
        lines[4:4] = [f"Folder pass: {with_role} of {judged} folders got a role; the rest have no folder context.", ""]
    for rec in db.iter_files():
        if rec.is_dir or rec.verdict is None:
            continue
        reason = "; ".join(rec.reasons) if rec.reasons else ""
        confidence = "" if rec.confidence is None else f"{rec.confidence:.2f}"
        lines.append(
            f"| `{rec.path}` | {rec.verdict} | {rec.list_ or ''} | {confidence} | {reason.replace('|', '/')} |"
        )
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path
