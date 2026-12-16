"""Two-pass local classifier (FINAL_PLAN.md §8).

Talks to an OpenAI-compatible `/v1/chat/completions` endpoint. The model only
proposes. Invalid JSON, contradictions, and safety conflicts become REVIEW and
are never stored as List 2. Results are cached by (quick hash, model, prompt
version) in the scan database, which lives under the output directory.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

import yaml

from .manual_review import MANUAL_REVIEW_REASON, apply_manual_review, is_manual_review

PROMPT_VERSION = 1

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
_REQUIRED = (
    "path",
    "detected_type",
    "language",
    "category",
    "summary",
    "contains_personal_data",
    "contains_financial_or_legal_information",
    "contains_unique_user_content",
    "origin_assessment",
    "content_read",
    "verdict",
    "confidence",
    "future_value",
    "reusability",
    "reasons",
    "uncertainties",
)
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
    """The endpoint could not be used. The scan must still finish."""


class ChatClient(Protocol):
    def complete(self, *, model: str, messages: list[dict[str, str]], timeout: float) -> str: ...


@dataclass
class ClassifierConfig:
    base_url: str = "http://127.0.0.1:8888/v1"
    api_key: str = ""
    model_pass1: str = "qwen3-4b"
    model_pass2: str = "qwen3-8b"
    batch_size: int = 20
    timeout: float = 60.0
    max_retries: int = 2
    pass1_keep: float = 0.85
    pass1_delete: float = 0.95
    prompt_version: int = PROMPT_VERSION

    def __post_init__(self) -> None:
        self.batch_size = min(50, max(1, int(self.batch_size)))
        self.timeout = float(self.timeout)
        self.max_retries = max(0, int(self.max_retries))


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

    def complete(self, *, model: str, messages: list[dict[str, str]], timeout: float) -> str:
        url = self._config.base_url.rstrip("/") + "/chat/completions"
        body = json.dumps({"model": model, "temperature": 0, "messages": messages}).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self._config.api_key:
            headers["Authorization"] = f"Bearer {self._config.api_key}"
        request = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            raise LLMUnreachable(str(exc)) from exc
        try:
            return str(payload["choices"][0]["message"]["content"])
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMUnreachable("chat completion response has no message content") from exc


def parse_model_list(payload: dict) -> list[str]:
    data = payload.get("data") or []
    return [str(item["id"]) for item in data if isinstance(item, dict) and item.get("id")]


def list_models(config: ClassifierConfig, *, timeout: float | None = None) -> list[str]:
    url = config.base_url.rstrip("/") + "/models"
    headers = {}
    if config.api_key:
        headers["Authorization"] = f"Bearer {config.api_key}"
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout or config.timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        raise LLMUnreachable(str(exc)) from exc
    return parse_model_list(payload)


def validate_response(payload: Any, expected_path: str) -> list[str]:
    """Return human-readable errors. An empty list means the object is acceptable."""
    if not isinstance(payload, dict):
        return ["response item is not an object"]
    errors: list[str] = []
    for key in _REQUIRED:
        if key not in payload:
            errors.append(f"missing {key}")
    if errors:
        return errors
    if payload["path"] != expected_path:
        errors.append("path does not match the file that was sent")
    if payload["category"] not in CATEGORIES:
        errors.append("category is not in the allowed set")
    if payload["verdict"] not in VERDICTS:
        errors.append("verdict must be KEEP, DELETE or REVIEW")
    if payload["content_read"] not in CONTENT_READ:
        errors.append("content_read must be full, partial or metadata_only")
    if payload["origin_assessment"] not in ORIGINS:
        errors.append("origin_assessment is not in the allowed set")
    if not isinstance(payload["language"], str):
        errors.append("language must be a string")
    if not isinstance(payload["summary"], str) or not payload["summary"].strip():
        errors.append("summary must be a non-empty string")
    confidence = payload["confidence"]
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= float(confidence) <= 1:
        errors.append("confidence must be a number from 0 to 1")
    for name in ("future_value", "reusability"):
        value = payload[name]
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10:
            errors.append(f"{name} must be an integer from 0 to 10")
    for name in ("reasons", "uncertainties"):
        value = payload[name]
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
    return errors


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
        "contains_personal_data, contains_financial_or_legal_information or contains_unique_user_content "
        "must be false, and uncertainties must be empty, whenever verdict is DELETE."
    )
    if pass_no == 2:
        system += " This is pass 2. Use the examples.\n" + _FEW_SHOT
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
) -> Path | None:
    """Classify pending files. Manual-review formats never call the model and never get list 2."""
    if on_progress is not None:
        on_progress()
    records = list(db.iter_files())
    siblings = sibling_summaries(records)
    for rec in records:
        if rec.is_dir or not is_manual_review(rec.ext, rec.magic_type):
            continue
        apply_manual_review(rec)
        db.upsert_file(rec)
    pending = [rec for rec in records if _needs_model(rec, config)]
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


def _needs_model(rec, config: ClassifierConfig) -> bool:
    if rec.is_dir or rec.is_reparse_point:
        return False
    if rec.scan_error in _SKIP_AI_ERRORS:
        return False
    if rec.magic_type in {"pe", "elf"} or rec.ext in {"exe", "dll", "sys"}:
        return False
    if is_manual_review(rec.ext, rec.magic_type):
        return False
    return not _already_complete(rec, config)


def _already_complete(rec, config: ClassifierConfig) -> bool:
    ai = rec.ai or {}
    if not ai.get("complete") or ai.get("error"):
        return False
    if ai.get("prompt_version") != config.prompt_version:
        return False
    return not rec.quick_hash or ai.get("quick_hash") == rec.quick_hash


def _run_pass(db, records, config, client, siblings, *, pass_no: int, model: str, on_progress=None) -> list:
    """Return files that still need the other pass. Unreachable stops this pass."""
    uncertain: list = []
    queue = []
    for rec in records:
        cached = _cached_payload(db, rec, model, config)
        if cached is None:
            queue.append(rec)
            continue
        if _apply_payload(rec, cached, model, pass_no, config, complete=_finished(rec, cached, pass_no, config)):
            db.upsert_file(rec)
            if not rec.ai.get("complete"):
                uncertain.append(rec)
        else:
            queue.append(rec)
    batches = list(_chunks(queue, config.batch_size))
    for index, batch in enumerate(batches):
        if on_progress is not None:
            on_progress()
        parsed = _ask(batch, model, pass_no, config, client, siblings)
        if parsed is None:
            for rec in batch:
                _mark_unreachable(rec, model, pass_no, config)
                db.upsert_file(rec)
            for later in batches[index + 1 :]:
                for rec in later:
                    _mark_unreachable(rec, model, pass_no, config)
                    db.upsert_file(rec)
            break
        for rec in batch:
            payload = parsed.get(rec.path)
            errors = validate_response(payload, rec.path)
            complete = bool(errors) or pass_no == 2 or _finished(rec, payload, pass_no, config)
            _apply_payload(rec, payload, model, pass_no, config, complete=complete, errors=errors)
            if rec.quick_hash and payload is not None and not errors:
                db.put_ai_cache(rec.quick_hash, model, config.prompt_version, payload)
            db.upsert_file(rec)
            if not rec.ai.get("complete"):
                uncertain.append(rec)
    return uncertain


def _finished(rec, payload, pass_no: int, config: ClassifierConfig) -> bool:
    if pass_no == 2 or not isinstance(payload, dict):
        return pass_no == 2
    errors = validate_response(payload, rec.path)
    if errors:
        return True
    verdict = payload["verdict"]
    confidence = float(payload["confidence"])
    if verdict == "KEEP" and confidence >= config.pass1_keep and not payload["uncertainties"]:
        return True
    return bool(
        verdict == "DELETE"
        and confidence >= config.pass1_delete
        and not payload["uncertainties"]
        and not blocked_delete(rec, payload)
    )


def _ask(batch, model, pass_no, config, client, siblings) -> dict[str, dict] | None:
    messages = build_messages(batch, pass_no=pass_no, siblings=siblings)
    last: dict[str, dict] = {}
    for _attempt in range(config.max_retries + 1):
        try:
            text = client.complete(model=model, messages=messages, timeout=config.timeout)
        except LLMUnreachable:
            return None
        parsed, error = parse_results(text)
        if error:
            continue
        last = parsed
        if all(not validate_response(parsed.get(rec.path), rec.path) for rec in batch):
            return parsed
    return last


def _cached_payload(db, rec, model: str, config: ClassifierConfig):
    if not rec.quick_hash:
        return None
    return db.get_ai_cache(rec.quick_hash, model, config.prompt_version)


def _apply_payload(rec, payload, model, pass_no, config, *, complete: bool, errors: list[str] | None = None) -> bool:
    if errors is None:
        errors = validate_response(payload, rec.path) if payload is not None else ["missing result"]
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


def _mark_unreachable(rec, model: str, pass_no: int, config: ClassifierConfig) -> None:
    rec.ai = {
        "prompt_version": config.prompt_version,
        "pass": pass_no,
        "model": model,
        "quick_hash": rec.quick_hash,
        "valid": False,
        "validation_errors": [],
        "result": None,
        "error": "unreachable",
        "complete": False,
    }
    rec.verdict = "REVIEW"
    rec.list_ = "1"
    rec.subcategory = "REVIEW_UNSCANNED"
    rec.confidence = None
    rec.reasons = ["LLM unreachable"]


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
