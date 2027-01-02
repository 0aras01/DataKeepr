"""Folder pass: the model describes each folder once, before the file passes.

The role is context for every file in the folder and a brake on model DELETEs
(engine._apply_model). It never moves a file to List 2 by itself.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import time
from collections import Counter

from .classifier import (
    ClassifierConfig,
    LLMRequestRejected,
    LLMTimeout,
    LLMUnreachable,
    _in_order,
    back_off,
    parse_results,
    wants_model,
)

ROLES = frozenset({"user_content", "reproducible", "mixed", "unknown"})
MAX_FILES = 150
MAX_SUBFOLDERS = 50
FOLDERS_PER_REQUEST = 5
_CACHE_PREFIX = "folder2:"  # old folder: entries have no confidence and would never get a label

_SYSTEM = (
    "You describe folders on an old Windows disk for Partition Auditor. The owner wants to rescue "
    "private files and unique information; anything that can be installed, downloaded or built again "
    "has no value to them. For each folder, judge what the folder is as a whole from its file and "
    "subfolder names, sizes and dates. role is one of: user_content (mainly the owner's own files: "
    "documents, photos, projects and source code, game saves, notes), reproducible (installed or "
    "downloaded software, build output, caches, system data), mixed (both), unknown (the names do "
    "not tell). what is at most 15 words. unique lists names of files or subfolders directly in this "
    "folder that hold unique user data, or is empty. Use the path string you were given. "
    'Reply with one JSON object and no markdown: {"results": [{"path": "...", "role": "...", '
    '"what": "...", "unique": ["..."]}]}.'
)


def folder_of(rel_path: str) -> str:
    """Parent folder of a rel_path; "" is the scan root."""
    return rel_path.rsplit("/", 1)[0] if "/" in rel_path else ""


def folder_inputs(records, wanted: dict[str, str]) -> dict[str, dict]:
    """Model input for each wanted folder (rel_path -> absolute path), built from records only."""
    files: dict[str, list] = {}
    subs: dict[str, list] = {}
    for rec in records:
        bucket = subs if rec.is_dir else files
        bucket.setdefault(folder_of(rec.rel_path), []).append(rec)
    return {rel: _folder_input(path, files.get(rel, []), subs.get(rel, []), files) for rel, path in wanted.items()}


def _folder_input(path: str, own: list, dirs: list, files: dict[str, list]) -> dict:
    own = sorted(own, key=lambda rec: rec.name.casefold())
    dirs = sorted(dirs, key=lambda rec: rec.name.casefold())
    return {
        "path": path,
        "files": [{"name": rec.name, "size": rec.size, "modified": _day(rec.mtime)} for rec in own[:MAX_FILES]],
        "more_files": max(0, len(own) - MAX_FILES),
        "extension_counts": dict(Counter(rec.ext or "(none)" for rec in own).most_common()),
        "subfolders": [_subfolder(rec, files.get(rec.rel_path, [])) for rec in dirs[:MAX_SUBFOLDERS]],
        "more_subfolders": max(0, len(dirs) - MAX_SUBFOLDERS),
    }


def _subfolder(rec, inside: list) -> dict:
    top = Counter(child.ext or "(none)" for child in inside).most_common(3)
    return {"name": rec.name, "files": len(inside), "top_extensions": [ext for ext, _ in top]}


def _day(stamp) -> str | None:
    if stamp is None:
        return None
    try:
        return time.strftime("%Y-%m-%d", time.gmtime(stamp))
    except (OSError, OverflowError, ValueError):
        return None


def validate_folder_answer(item, expected_path: str) -> dict | None:
    """A usable folder role, or None. An unusable answer means no role: no context, no brake."""
    if not isinstance(item, dict) or item.get("path") != expected_path:
        return None
    role = item.get("role")
    if not isinstance(role, str) or role not in ROLES:
        return None
    what = item.get("what")
    unique = item.get("unique")
    names = unique if isinstance(unique, list) else []
    cleaned = {name.strip().rstrip("/\\").casefold() for name in names if isinstance(name, str) and name.strip()}
    confidence = item.get("confidence")
    if not isinstance(confidence, bool) and isinstance(confidence, (int, float)) and 0 <= float(confidence) <= 1:
        confidence = float(confidence)
    else:
        confidence = None
    probabilities = item.get("probabilities")
    if not isinstance(probabilities, dict):
        probabilities = None
    return {
        "path": expected_path,
        "role": role,
        "what": what.strip()[:200] if isinstance(what, str) else "",
        "unique": sorted(cleaned),
        "confidence": confidence,
        "probabilities": probabilities,
    }


def folder_messages(items: list[dict]) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": _SYSTEM},
        {"role": "user", "content": json.dumps({"folders": items}, ensure_ascii=False)},
    ]


def run_folder_pass(
    db,
    config: ClassifierConfig,
    client,
    *,
    skip_paths: frozenset[str] | set[str] = frozenset(),
    on_progress=None,
) -> tuple[int, int]:
    """Judge every folder that directly holds a file going to the model, then store each
    file's folder role in its evidence. Returns (folders with a role, folders judged).

    Raises LLMUnreachable when the endpoint stops answering; a rerun resumes from the cache.
    """
    records = list(db.iter_files())
    wanted: dict[str, str] = {}
    for rec in records:
        if rec.path not in skip_paths and wants_model(rec):
            folder_path = rec.path[: len(rec.path) - len(rec.name)].rstrip("\\/")
            wanted.setdefault(folder_of(rec.rel_path), folder_path)
    inputs = folder_inputs(records, wanted)
    # With folder_provider="jev" the cache keys and the requests name the Jev model instead.
    model = config.model_jev if config.folder_provider == "jev" else config.model_pass2
    roles: dict[str, dict] = {}
    queue: list[tuple[str, dict, str]] = []
    for rel, item in inputs.items():
        digest = hashlib.sha1(json.dumps(item, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
        key = _CACHE_PREFIX + digest
        cached = db.get_ai_cache(key, model, config.prompt_version)
        if isinstance(cached, dict):
            roles[rel] = cached
        else:
            queue.append((rel, item, key))
    total = len(inputs)
    done = len(roles)
    if on_progress is not None:
        on_progress(done, total)
    chunks = [queue[start : start + FOLDERS_PER_REQUEST] for start in range(0, len(queue), FOLDERS_PER_REQUEST)]

    def ask(chunk):
        return _ask([item for _, item, _ in chunk], model, config, client)

    with contextlib.closing(_in_order(ask, chunks, config.parallel_requests)) as replies:
        for chunk, result in replies:
            answers = result()
            if answers is None:
                raise LLMUnreachable(
                    f"model endpoint did not answer during the folder pass (model {model}); "
                    f"{total - done} of {total} folders are left — run the scan again to resume, "
                    "or rerun with --no-ai to scan without AI."
                )
            for rel, item, key in chunk:
                role = answers.get(item["path"])
                if role is not None:
                    roles[rel] = role
                    db.put_ai_cache(key, model, config.prompt_version, role)
            done += len(chunk)
            if on_progress is not None:
                on_progress(done, total)
    db.upsert_files(attach_roles(records, roles))
    return len(roles), total


def _ask(items: list[dict], model: str, config: ClassifierConfig, client) -> dict[str, dict] | None:
    """Folder path -> role. None = the endpoint stopped answering.

    A refused or timed-out request is split into single folders; a single folder the
    server still refuses gets no role, one that still times out counts as unreachable
    (the same rules as the file passes).
    """
    messages = folder_messages(items)
    roles: dict[str, dict] = {}
    attempts = config.max_retries + 1
    for attempt in range(attempts):
        try:
            text = client.complete(model=model, messages=messages, timeout=config.timeout)
        except (LLMRequestRejected, LLMTimeout) as exc:
            if len(items) > 1:
                return _ask_each(items, model, config, client)
            return None if isinstance(exc, LLMTimeout) else {}
        except LLMUnreachable as exc:
            if attempt + 1 >= attempts:
                return None
            back_off(config, attempt, exc)
            continue
        parsed, error = parse_results(text)
        if error:
            continue
        for item in items:
            role = validate_folder_answer(parsed.get(item["path"]), item["path"])
            if role is not None:
                roles[item["path"]] = role
        if len(roles) == len(items):
            break
    return roles


def _ask_each(items: list[dict], model: str, config: ClassifierConfig, client) -> dict[str, dict] | None:
    merged: dict[str, dict] = {}
    for item in items:
        sub = _ask([item], model, config, client)
        if sub is None:
            return None
        merged.update(sub)
    return merged


def attach_roles(records, roles: dict[str, dict]) -> list:
    """Store each file's folder role and up to two ancestor roles in its evidence.

    Returns the records whose evidence changed (a folder without a role clears it).
    """
    changed = []
    for rec in records:
        if rec.is_dir:
            continue
        folder = folder_of(rec.rel_path)
        role = roles.get(folder)
        own = None
        if role is not None:
            own = {
                "role": role["role"],
                "what": role["what"],
                "named_unique": rec.name.casefold() in role["unique"],
                "confidence": role.get("confidence"),
                "probabilities": role.get("probabilities"),
            }
        ancestors = [
            {"path": roles[up]["path"], "role": roles[up]["role"], "what": roles[up]["what"]}
            for up in _ancestors(folder)
            if up in roles
        ][:2]
        if (rec.evidence.get("folder_role"), rec.evidence.get("ancestor_roles")) == (own, ancestors or None):
            continue
        _set(rec.evidence, "folder_role", own)
        _set(rec.evidence, "ancestor_roles", ancestors or None)
        changed.append(rec)
    return changed


def _ancestors(folder: str):
    while folder:
        folder = folder_of(folder)
        yield folder


def _set(evidence: dict, key: str, value) -> None:
    if value is None:
        evidence.pop(key, None)
    else:
        evidence[key] = value
