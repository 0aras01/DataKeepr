"""Folder labels from the TypeSafe Jev model (https://typesafe.ai).

With `folder_provider="jev"` this client replaces the chat client for the
folder pass only; the file passes keep their endpoint. It answers the batch
`folders.folder_messages` builds with one `system_one` call per folder: a
single Choice question whose labels are exactly the roles the pass stores
(folders.ROLES). `complete` returns the same `{"results": [...]}` JSON the
chat client returns, so chunking, splitting, caching and validation in
folders.py are reused untouched. A Choice answers only the role, so `what`
stays empty and no file is `named_unique` — the `user_content` brake and the
`reproducible` second proof still work, the folder description does not.

The SDK is a regular dependency and reads the API key from TYPESAFE_API_KEY,
so it is imported lazily. SDK retries are turned off: folders.py retries on
its own terms (max_retries, back-off, split).
"""

from __future__ import annotations

import json
import threading

from .classifier import LLMRequestRejected, LLMTimeout, LLMUnreachable, parse_results

JEV_MODEL = "jev-latest"

_INSTRUCTIONS = (
    "You are viewing the folders on the old Windows drive. The owner wishes to recover private files and unique "
    "information; anything that can be installed, downloaded or recreated is of no value to him.\n"
    "For each folder, assess its contents as a whole, based on the names of the files and subfolders, their sizes "
    "and dates. The folder arrives as JSON: its absolute path, the files directly inside (name, size in bytes, "
    "modified date), extension counts, and the subfolders."
)
_CRITERIA = {
    "user_content": "mainly the owner's own files: documents, photos, projects and source code, game saves, notes",
    "reproducible": "installed or downloaded software, build output, caches, system data",
    "mixed": "both",
    "unknown": "the names do not tell",
}


class JevFolderClient:
    """The ChatClient protocol, answered by the TypeSafe Jev API."""

    def __init__(self, config, *, api_key: str | None = None, sdk=None) -> None:
        self._model = config.model_jev
        self._api_key = api_key
        self._client = sdk
        self._question = None
        self._lock = threading.Lock()

    def complete(self, *, model: str, messages: list[dict[str, str]], timeout: float) -> str:
        results = []
        for item in _folders_from(messages):
            role = self._ask(model, item, timeout)
            if role is not None:
                results.append(
                    {
                        "path": item["path"],
                        "role": role["role"],
                        "what": "",
                        "unique": [],
                        "confidence": role["confidence"],
                        "probabilities": role["probabilities"],
                    }
                )
        return json.dumps({"results": results}, ensure_ascii=False)

    def _ask(self, model: str, folder: dict, timeout: float) -> dict | None:
        client = self._sdk_client()
        with self._lock:
            if self._question is None:
                question, _ = _sdk_types()
                self._question = question(instructions=_INSTRUCTIONS, criteria=_CRITERIA)
        try:
            response = client.system_one(state=folder, questions={"role": self._question}, model=model, timeout=timeout)
            answer = response.choices.get("role")
        except Exception as exc:
            raise _translate(exc) from exc
        choice = getattr(answer, "choice", None)
        if not isinstance(choice, str):
            return None
        confidence = _confidence(getattr(answer, "confidence", None))
        return {
            "role": choice,
            "confidence": confidence,
            "probabilities": _probabilities(getattr(answer, "probabilities", None)),
        }

    def _sdk_client(self):
        if self._client is None:
            with self._lock:
                if self._client is None:
                    try:
                        _, sdk_client = _sdk_types()
                        self._client = sdk_client(model=self._model, api_key=self._api_key, retry=_no_retries())
                    except ImportError as exc:
                        raise LLMUnreachable(
                            "the Jev folder pass needs typesafe-sdk (or rerun "
                            "with --folder-provider chat to use the pass-2 model, or --no-ai)"
                        ) from exc
                    except Exception as exc:
                        raise LLMUnreachable(f"the Jev client could not start: {exc}") from exc
        return self._client


def _confidence(value) -> float | None:
    """A number in [0, 1]; anything else (including a missing value) is None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    value = float(value)
    return value if 0.0 <= value <= 1.0 else None


def _probabilities(value) -> dict | None:
    """A dict of role -> numeric probability; anything else is None."""
    if not isinstance(value, dict):
        return None
    cleaned = {}
    for key, item in value.items():
        if isinstance(key, str) and isinstance(item, (int, float)) and not isinstance(item, bool):
            cleaned[key] = float(item)
    return cleaned or None


def check_jev(config, client) -> None:
    """Ask Jev about one made-up folder before the scan touches the disk.

    A missing TYPESAFE_API_KEY or an unknown model id would otherwise only
    appear after the whole walk, on the first real folder batch.
    """
    from .folders import folder_messages, validate_folder_answer

    probe = {
        "path": "C:\\Users\\owner\\Documents\\Probe",
        "files": [{"name": "notes.txt", "size": 123, "modified": "2024-05-01"}],
        "more_files": 0,
        "extension_counts": {"txt": 1},
        "subfolders": [],
        "more_subfolders": 0,
    }
    try:
        text = client.complete(model=config.model_jev, messages=folder_messages([probe]), timeout=config.timeout)
    except LLMUnreachable as exc:
        # Every mapped error names its own fix (key, model id, install); this only frames the phase.
        raise LLMUnreachable(f"the Jev folder pass is not ready: {exc}") from exc
    parsed, error = parse_results(text)
    if error or validate_folder_answer(parsed.get(probe["path"]), probe["path"]) is None:
        raise LLMUnreachable(f"the Jev model '{config.model_jev}' did not answer the test folder with a role")


def _folders_from(messages: list[dict[str, str]]) -> list[dict]:
    """The folder items of a `folder_messages` request; nothing else can be answered here."""
    try:
        folders = json.loads(messages[1]["content"])["folders"]
        assert isinstance(folders, list)
        assert all(isinstance(item, dict) and isinstance(item.get("path"), str) for item in folders)
    except (IndexError, KeyError, TypeError, ValueError, AssertionError) as exc:
        raise LLMRequestRejected("the Jev folder client only answers batches built by folders.folder_messages") from exc
    return folders


def _sdk_types():
    """(Choice, TypeSafeClient) — imported only when a real request is due."""
    from typesafe_sdk import Choice, TypeSafeClient

    return Choice, TypeSafeClient


def _no_retries():
    from typesafe_sdk import RetryPolicy

    return RetryPolicy(max_retries=0)


def _translate(exc: Exception) -> LLMUnreachable:
    """A SDK failure as the matching classifier error, so folders.py reacts as it does to HTTP."""
    from typesafe_sdk import (
        TypeSafeAPIConnectionError,
        TypeSafeAPIError,
        TypeSafeAPIResponseValidationError,
        TypeSafeAuthenticationError,
        TypeSafeBadRequestError,
        TypeSafeError,
        TypeSafeNotFoundError,
        TypeSafePermissionDeniedError,
        TypeSafeRateLimitError,
        TypeSafeUnprocessableEntityError,
    )

    if isinstance(exc, TypeSafeAPIConnectionError):
        # Covers TypeSafeAPITimeoutError: a slow answer may fit a smaller batch (folders.py splits).
        if isinstance(exc, TimeoutError):
            return LLMTimeout(str(exc) or "request timed out")
        return LLMUnreachable(str(exc) or "connection failed")
    if isinstance(exc, (TypeSafeBadRequestError, TypeSafeUnprocessableEntityError)):
        return LLMRequestRejected(str(exc))
    if isinstance(exc, TypeSafeRateLimitError):
        wait = (exc.retry_after_ms or 0) / 1000 or None
        return LLMUnreachable(str(exc), retry_after=wait)
    if isinstance(exc, (TypeSafeAuthenticationError, TypeSafePermissionDeniedError)):
        return LLMUnreachable(f"{exc}. Check TYPESAFE_API_KEY.")
    if isinstance(exc, TypeSafeNotFoundError):
        return LLMUnreachable(f"{exc}. --jev-model must name a model the API serves (default {JEV_MODEL}).")
    if isinstance(exc, (TypeSafeAPIError, TypeSafeAPIResponseValidationError, TypeSafeError)):
        return LLMUnreachable(str(exc) or type(exc).__name__)
    return LLMUnreachable(f"unexpected error: {exc!r}")
