# Folder Pass Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let the model judge each folder once (what it is, which items are unique) and use that role as context for every file in it and as a brake on model DELETEs; also stop sending rule-decided (pool A) files to the model.

**Architecture:** A new module `folders.py` builds a compact listing per folder from the database, asks the pass-2 model for a role, caches it in `ai_cache` and stores each file's folder role in `evidence`. The controller runs it as a new `folders` phase between `installation` and `classify`, after computing (in `engine.py`) the files whose decision ignores the model. The file prompt reads the role from `evidence`; `engine._apply_model` turns a `user_content` role into a List 2 blocker.

**Tech Stack:** Python 3.12 stdlib, pytest, ruff. Spec: `Docs/superpowers/specs/2026-12-18-folder-pass-design.md`.

**Conventions for every task**

- Work in `F:\Repos\DataKeepr` on branch `folder-pass` (already created). Shell is Git Bash.
- Run tests with:
  `NO_PROXY=127.0.0.1,localhost .venv/Scripts/python -m pytest -q -p no:cacheprovider <targets>`
- Lint changed files with `.venv/Scripts/ruff check <files>`. Other files have old ruff errors; leave them.
- Commit messages: one imperative subject line, a blank line, then this trailer exactly:
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`
- Never push.

---

### Task 1: Step 0 — rule-decided files skip the model

**Files:**
- Modify: `src/partition_auditor/engine.py` (add `decided_without_model` after `decide_all`)
- Modify: `src/partition_auditor/classifier.py` (`classify_records`, `_needs_model`, new `wants_model`)
- Test: `tests/test_engine.py`, `tests/test_classifier.py`

- [ ] **Step 1: Write the failing engine test** — append to `tests/test_engine.py`:

```python
def test_pool_a_files_are_decided_without_the_model():
    from partition_auditor.engine import decided_without_model

    system_log = _file("Windows/System32/catroot2/edb.log", owner_sid="S-1-5-18")
    note = _file("Users/Jan/Desktop/notes.txt")
    skip = decided_without_model([system_log, note], _ctx())
    assert system_log.path in skip
    assert note.path not in skip
```

- [ ] **Step 2: Write the failing classifier test** — append to `tests/test_classifier.py`:

```python
def test_files_the_engine_decides_without_the_model_are_not_sent(tmp_path: Path):
    system = make_record(
        path=r"D:\Windows\System32\catroot2\edb.log",
        rel_path="Windows/System32/catroot2/edb.log",
        name="edb.log",
        ext="log",
        size=4,
    )
    note = make_record(path=r"D:\notes.txt", rel_path="notes.txt", name="notes.txt", ext="txt", size=4)
    db = _store(tmp_path, system, note)
    client = FakeClient([_response([_payload(note.path, confidence=0.97)])])
    classify_records(db, ClassifierConfig(pass1_keep=0.85), client, output=tmp_path, skip_paths={system.path})
    sent = json.loads(client.calls[0]["messages"][1]["content"])["files"]
    assert [item["path"] for item in sent] == [note.path]
    db.close()
```

- [ ] **Step 3: Run both tests to verify they fail**

Run: `... pytest ... tests/test_engine.py::test_pool_a_files_are_decided_without_the_model tests/test_classifier.py::test_files_the_engine_decides_without_the_model_are_not_sent`
Expected: FAIL — `ImportError: cannot import name 'decided_without_model'` and `TypeError: classify_records() got an unexpected keyword argument 'skip_paths'`.

- [ ] **Step 4: Implement `decided_without_model`** — in `src/partition_auditor/engine.py`, directly after the `decide_all` function, add:

```python
def decided_without_model(records: list[FileRecord], context: DecisionContext) -> set[str]:
    """Paths whose decision never reads the model's answer (FINAL_PLAN §2).

    Mirrors the order in _decide_one: Register 3 and the recycle bin, then driver
    packages (a model KEEP matters there, so they still go to the model), then pool A.
    """
    context.driver_packages = _recognise_driver_packages(records, context.rules)
    return {rec.path for rec in records if not rec.is_dir and _ignores_model(rec, context)}


def _ignores_model(rec: FileRecord, context: DecisionContext) -> bool:
    if rec.scan_error or rec.is_reparse_point or rec.is_offline:
        return True
    if _under_name(_rel(rec), context.rules.recycle_bin):
        return True
    if _driver_package_for(rec, context) is not None:
        return False
    return _pool_a(rec, context)
```

- [ ] **Step 5: Implement `skip_paths` and `wants_model`** — in `src/partition_auditor/classifier.py`:

Replace the whole `_needs_model` function with:

```python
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
```

In `classify_records`, add a keyword parameter after `on_progress=None`:

```python
    skip_paths: frozenset[str] | set[str] = frozenset(),
```

add this line to its docstring (after the first line):

```python
    `skip_paths` are files the engine decides by rule; they are never sent to the model.
```

and change the `pending = ...` line to:

```python
    pending = [rec for rec in records if rec.path not in skip_paths and _needs_model(rec, config)]
```

- [ ] **Step 6: Run the two tests, then the whole suite**

Run: `... pytest ... tests/test_engine.py tests/test_classifier.py`
Expected: PASS. Then `... pytest ... --ignore=tests/test_scale.py` — expected: all pass, 2 skipped.

- [ ] **Step 7: Commit**

```bash
git add src/partition_auditor/engine.py src/partition_auditor/classifier.py tests/test_engine.py tests/test_classifier.py
git commit -m "Compute rule-decided files and keep them away from the model" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 2: Folder listing and answer validation (`folders.py`, pure functions)

**Files:**
- Create: `src/partition_auditor/folders.py`
- Create: `tests/test_folders.py`

- [ ] **Step 1: Write the failing tests** — create `tests/test_folders.py`:

```python
"""Folder pass (Docs/superpowers/specs/2026-12-18-folder-pass-design.md). No network."""

import json
from pathlib import Path

import pytest

from partition_auditor.classifier import ClassifierConfig, LLMRequestRejected, LLMUnreachable
from partition_auditor.db import Database
from partition_auditor.folders import folder_inputs, run_folder_pass, validate_folder_answer
from partition_auditor.models import make_record


def _rec(rel: str, *, size: int = 1, is_dir: bool = False, **kwargs):
    name = rel.rsplit("/", 1)[-1]
    ext = "" if is_dir or "." not in name else name.rsplit(".", 1)[-1].casefold()
    path = "D:\\" + rel.replace("/", "\\")
    return make_record(path=path, rel_path=rel, name=name, ext=ext, size=size, is_dir=is_dir, **kwargs)


def _db(tmp_path: Path, *records) -> Database:
    db = Database(tmp_path / "audit.sqlite")
    db.open()
    for rec in records:
        db.upsert_file(rec)
    return db


def test_folder_input_lists_names_with_caps():
    files = [_rec(f"big/f{i:03}.txt", size=i, mtime=1700000000.0) for i in range(160)]
    dirs = [_rec(f"big/sub{i:02}", is_dir=True) for i in range(55)]
    inner = _rec("big/sub00/a.sav")
    item = folder_inputs(files + dirs + [inner], {"big": "D:\\big"})["big"]
    assert item["path"] == "D:\\big"
    assert len(item["files"]) == 150
    assert item["more_files"] == 10
    assert item["files"][0] == {"name": "f000.txt", "size": 0, "modified": "2023-11-14"}
    assert item["extension_counts"] == {"txt": 160}
    assert len(item["subfolders"]) == 50
    assert item["more_subfolders"] == 5
    assert item["subfolders"][0] == {"name": "sub00", "files": 1, "top_extensions": ["sav"]}


def test_folder_answer_validation():
    answer = {"path": "D:\\g", "role": "reproducible", "what": " installed game ", "unique": ["Save/", 3, ""]}
    assert validate_folder_answer(answer, "D:\\g") == {
        "path": "D:\\g",
        "role": "reproducible",
        "what": "installed game",
        "unique": ["save"],
    }
    assert validate_folder_answer({"path": "D:\\other", "role": "mixed"}, "D:\\g") is None
    assert validate_folder_answer({"path": "D:\\g", "role": "personal"}, "D:\\g") is None
    assert validate_folder_answer(["not", "a", "dict"], "D:\\g") is None
```

- [ ] **Step 2: Run them to verify they fail**

Run: `... pytest ... tests/test_folders.py`
Expected: FAIL — `ModuleNotFoundError: No module named 'partition_auditor.folders'`.

- [ ] **Step 3: Create `src/partition_auditor/folders.py`** with the pure helpers (Task 3 adds the model calls to the same file):

```python
"""Folder pass: the model describes each folder once, before the file passes.

The role is context for every file in the folder and a brake on model DELETEs
(engine._apply_model). It never moves a file to List 2 by itself.
"""

from __future__ import annotations

import json
import time
from collections import Counter

ROLES = frozenset({"user_content", "reproducible", "mixed", "unknown"})
MAX_FILES = 150
MAX_SUBFOLDERS = 50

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
    return {
        "path": expected_path,
        "role": role,
        "what": what.strip()[:200] if isinstance(what, str) else "",
        "unique": sorted({name.strip().rstrip("/\\").casefold() for name in names if isinstance(name, str) and name.strip()}),
    }


def folder_messages(items: list[dict]) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": _SYSTEM},
        {"role": "user", "content": json.dumps({"folders": items}, ensure_ascii=False)},
    ]
```

Note: `run_folder_pass` is imported by the test module but defined in Task 3; until then, temporarily change the import line in `tests/test_folders.py` to `from partition_auditor.folders import folder_inputs, validate_folder_answer` and restore it in Task 3 Step 1.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `... pytest ... tests/test_folders.py`
Expected: 2 passed. Then `.venv/Scripts/ruff check src/partition_auditor/folders.py tests/test_folders.py` — expected: All checks passed (wrap the long `"unique": sorted(...)` line if ruff reports E501).

- [ ] **Step 5: Commit**

```bash
git add src/partition_auditor/folders.py tests/test_folders.py
git commit -m "Add folder listing and folder-role validation for the folder pass" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 3: Ask the model about folders, cache roles, store them on files

**Files:**
- Modify: `src/partition_auditor/folders.py`
- Test: `tests/test_folders.py`

- [ ] **Step 1: Restore the import and write the failing tests** — set the import line in `tests/test_folders.py` back to
`from partition_auditor.folders import folder_inputs, run_folder_pass, validate_folder_answer` and append:

```python
class FolderClient:
    """Answers every folder with the same role."""

    def __init__(self, *, role: str = "user_content", unique=()) -> None:
        self.role = role
        self.unique = list(unique)
        self.calls: list[str] = []

    def complete(self, *, model, messages, timeout):
        self.calls.append(model)
        folders = json.loads(messages[1]["content"])["folders"]
        results = [
            {"path": item["path"], "role": self.role, "what": "trip photos", "unique": self.unique}
            for item in folders
        ]
        return json.dumps({"results": results})


def test_folder_pass_stores_roles_and_reuses_the_cache(tmp_path: Path):
    photo = _rec("Trip/IMG_1.dat", size=5)
    deep = _rec("Trip/raw/x.dat", size=5)
    raw = _rec("Trip/raw", is_dir=True)
    db = _db(tmp_path, photo, deep, raw)
    client = FolderClient(unique=["IMG_1.dat"])
    config = ClassifierConfig(model_pass2="strong", max_retries=0, retry_backoff=0)
    assert run_folder_pass(db, config, client) == (2, 2)
    assert client.calls == ["strong"]  # both folders fit in one request
    stored = db.get_file(photo.path)
    assert stored.evidence["folder_role"] == {"role": "user_content", "what": "trip photos", "named_unique": True}
    inner = db.get_file(deep.path)
    assert inner.evidence["folder_role"]["named_unique"] is False
    assert inner.evidence["ancestor_roles"] == [{"path": "D:\\Trip", "role": "user_content", "what": "trip photos"}]
    assert run_folder_pass(db, config, client) == (2, 2)
    assert client.calls == ["strong"]  # unchanged folders come from the cache
    db.close()


def test_skipped_files_do_not_make_their_folder_judged(tmp_path: Path):
    system = _rec("Windows/edb.log")
    db = _db(tmp_path, system)
    client = FolderClient()
    assert run_folder_pass(db, ClassifierConfig(), client, skip_paths={system.path}) == (0, 0)
    assert client.calls == []
    db.close()


def test_unusable_or_refused_folder_answers_leave_no_role(tmp_path: Path):
    first = _rec("A/x.dat")
    second = _rec("B/y.dat")
    db = _db(tmp_path, first, second)

    class Client:
        def __init__(self) -> None:
            self.sizes: list[int] = []

        def complete(self, *, model, messages, timeout):
            folders = json.loads(messages[1]["content"])["folders"]
            self.sizes.append(len(folders))
            if len(folders) > 1:
                raise LLMRequestRejected("HTTP Error 400: context too long")
            if folders[0]["path"] == "D:\\A":
                raise LLMRequestRejected("HTTP Error 400: still too long")
            return json.dumps({"results": [{"path": "D:\\B", "role": "nonsense"}]})

    client = Client()
    assert run_folder_pass(db, ClassifierConfig(max_retries=0, retry_backoff=0), client) == (0, 2)
    assert client.sizes == [2, 1, 1]
    assert "folder_role" not in db.get_file(first.path).evidence
    assert "folder_role" not in db.get_file(second.path).evidence
    db.close()


def test_folder_pass_raises_when_the_endpoint_stops_answering(tmp_path: Path):
    db = _db(tmp_path, _rec("A/x.dat"))

    class Down:
        def complete(self, *, model, messages, timeout):
            raise LLMUnreachable("connection refused")

    with pytest.raises(LLMUnreachable, match="folder pass"):
        run_folder_pass(db, ClassifierConfig(max_retries=1, retry_backoff=0), Down())
    db.close()
```

- [ ] **Step 2: Run them to verify they fail**

Run: `... pytest ... tests/test_folders.py`
Expected: FAIL — `ImportError: cannot import name 'run_folder_pass'`.

- [ ] **Step 3: Implement** — in `src/partition_auditor/folders.py`:

Add to the imports (below `from collections import Counter`):

```python
import hashlib

from .classifier import (
    ClassifierConfig,
    LLMRequestRejected,
    LLMTimeout,
    LLMUnreachable,
    parse_results,
    wants_model,
)
```

(keep imports sorted the way ruff's isort wants: stdlib `hashlib, json, time, collections` together, then the relative import.)

Add below `MAX_SUBFOLDERS = 50`:

```python
FOLDERS_PER_REQUEST = 5
_CACHE_PREFIX = "folder:"
```

Append at the end of the file:

```python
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
    model = config.model_pass2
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
    for start in range(0, len(queue), FOLDERS_PER_REQUEST):
        chunk = queue[start : start + FOLDERS_PER_REQUEST]
        answers = _ask([item for _, item, _ in chunk], model, config, client)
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
        except LLMUnreachable:
            if attempt + 1 >= attempts:
                return None
            if config.retry_backoff > 0:
                time.sleep(config.retry_backoff * (2**attempt))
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
            own = {"role": role["role"], "what": role["what"], "named_unique": rec.name.casefold() in role["unique"]}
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
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `... pytest ... tests/test_folders.py`
Expected: 6 passed. Then ruff on `src/partition_auditor/folders.py tests/test_folders.py` — expected clean.

- [ ] **Step 5: Commit**

```bash
git add src/partition_auditor/folders.py tests/test_folders.py
git commit -m "Ask the model for folder roles, cache them and store them on files" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 4: File prompt carries the folder roles

**Files:**
- Modify: `src/partition_auditor/classifier.py` (`PROMPT_VERSION` at line ~29, `build_messages`, `_file_context`)
- Test: `tests/test_classifier.py`

- [ ] **Step 1: Write the failing test** — append to `tests/test_classifier.py`:

```python
def test_file_prompt_carries_the_folder_roles():
    from partition_auditor.classifier import PROMPT_VERSION, build_messages

    rec = make_record(path=r"D:\Trip\a.dat", rel_path="Trip/a.dat", name="a.dat", ext="dat", size=1)
    rec.evidence["folder_role"] = {"role": "user_content", "what": "trip photos", "named_unique": True}
    rec.evidence["ancestor_roles"] = [{"path": "D:\\", "role": "mixed", "what": "old system disk"}]
    messages = build_messages([rec], pass_no=1, siblings={})
    item = json.loads(messages[1]["content"])["files"][0]
    assert item["folder_role"]["named_unique"] is True
    assert item["ancestor_roles"][0]["role"] == "mixed"
    assert "folder_role" in messages[0]["content"]
    assert PROMPT_VERSION == 2
```

- [ ] **Step 2: Run it to verify it fails**

Run: `... pytest ... tests/test_classifier.py::test_file_prompt_carries_the_folder_roles`
Expected: FAIL — `KeyError: 'folder_role'`.

- [ ] **Step 3: Implement** — in `src/partition_auditor/classifier.py`:

1. Change `PROMPT_VERSION = 1` to `PROMPT_VERSION = 2`.
2. In `_file_context`, after the `"parent_folder": siblings.get(grand, ""),` line, add:

```python
        "folder_role": rec.evidence.get("folder_role"),
        "ancestor_roles": rec.evidence.get("ancestor_roles") or [],
```

3. In `build_messages`, directly after the string `"and decide consistently with the neighbouring files. "` add these two string literals to the concatenated `system` text:

```python
        "folder_role describes the file's folder as a whole and ancestor_roles the folders above it: "
        "use them to tell the owner's unique data from content that can be installed, downloaded or "
        "built again, but judge this file on its own evidence. named_unique means the folder review "
        "named this file as unique user data. "
```

- [ ] **Step 4: Run the test, then the whole suite**

Run: `... pytest ... tests/test_classifier.py` then `... pytest ... --ignore=tests/test_scale.py`
Expected: all pass, 2 skipped. If a test asserts the old prompt version 1, update it to `PROMPT_VERSION`.

- [ ] **Step 5: Commit**

```bash
git add src/partition_auditor/classifier.py tests/test_classifier.py
git commit -m "Give the file prompt its folder role and bump the prompt version" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 5: Folder brake on model DELETEs

**Files:**
- Modify: `src/partition_auditor/engine.py` (`_apply_model`, new `_folder_brake`)
- Test: `tests/test_engine.py`

- [ ] **Step 1: Write the failing tests** — append to `tests/test_engine.py`:

```python
def test_model_delete_in_a_user_content_folder_is_held_for_review():
    rec = _file("Trip/raw0001.dat")
    rec.ai = _ai_result(verdict="DELETE", confidence=0.99, category="cache", reasons=["looks like cache"])
    rec.evidence["folder_role"] = {"role": "user_content", "what": "trip photos", "named_unique": False}
    decide_all([rec], _ctx())
    assert rec.list_ == "1"
    assert rec.verdict == "REVIEW"
    assert "safety rules blocked List 2: folder holds user content (trip photos)" in rec.reasons


def test_file_named_unique_by_the_folder_pass_is_held_for_review():
    rec = _file("Games/Heroes3/slot1.dat")
    rec.ai = _ai_result(verdict="DELETE", confidence=0.99, category="cache")
    rec.evidence["folder_role"] = {"role": "reproducible", "what": "installed game", "named_unique": True}
    decide_all([rec], _ctx())
    assert rec.list_ == "1"
    assert any("folder pass named this file unique" in reason for reason in rec.reasons)


def test_reproducible_folder_role_does_not_change_a_list_2_decision():
    rec = _file("Program Files/Foo/misc.bin")
    rec.ai = _ai_result(category="system", origin_assessment="probably_system")
    rec.evidence["folder_role"] = {"role": "reproducible", "what": "installed app", "named_unique": False}
    decide_all([rec], _ctx())
    assert rec.list_ == "2"
```

- [ ] **Step 2: Run them to verify the first two fail**

Run: `... pytest ... tests/test_engine.py -k "folder"`
Expected: the two brake tests FAIL (`assert '2' == '1'`); the reproducible test passes already.

- [ ] **Step 3: Implement** — in `src/partition_auditor/engine.py`, in `_apply_model`, replace

```python
    blockers = list2_blockers(_preview_delete(rec), rules) if verdict == "DELETE" else []
```

with

```python
    blockers = list2_blockers(_preview_delete(rec), rules) if verdict == "DELETE" else []
    brake = _folder_brake(rec) if verdict == "DELETE" else None
    if brake:
        blockers.append(brake)
```

and add after `_apply_model`:

```python
def _folder_brake(rec: FileRecord) -> str | None:
    """The folder pass can only make a model DELETE safer, never push a file to List 2."""
    role = (rec.evidence or {}).get("folder_role")
    if not isinstance(role, dict):
        return None
    if role.get("named_unique"):
        return "folder pass named this file unique"
    if role.get("role") == "user_content":
        return f"folder holds user content ({role.get('what') or 'no description'})"
    return None
```

- [ ] **Step 4: Run the tests, then the whole suite**

Run: `... pytest ... tests/test_engine.py` then `... pytest ... --ignore=tests/test_scale.py`
Expected: all pass, 2 skipped.

- [ ] **Step 5: Commit**

```bash
git add src/partition_auditor/engine.py tests/test_engine.py
git commit -m "Hold model DELETEs in user-content folders for review" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 6: Run the folder pass in the scan

**Files:**
- Modify: `src/partition_auditor/controller.py` (imports, installation → classify block around lines 418-448, `_classify_progress`)
- Modify: `src/partition_auditor/classifier.py` (`_write_report`)
- Test: `tests/test_folders.py`, `tests/test_scan_control.py`

- [ ] **Step 1: Write the failing integration test** — append to `tests/test_folders.py`:

```python
def test_scan_runs_the_folder_pass_first_and_files_carry_the_role(tmp_path: Path):
    from partition_auditor.controller import run_scan
    from tests.test_classifier import _payload

    source = tmp_path / "part"
    (source / "Photos").mkdir(parents=True)
    (source / "Photos" / "trip.dat").write_bytes(b"\x00\x01raw")
    kinds: list[str] = []

    class Client:
        def complete(self, *, model, messages, timeout):
            body = json.loads(messages[1]["content"])
            if "folders" in body:
                kinds.append("folders")
                results = [
                    {"path": item["path"], "role": "user_content", "what": "trip notes", "unique": []}
                    for item in body["folders"]
                ]
            else:
                kinds.append("files")
                results = [
                    _payload(item["path"], verdict="DELETE", confidence=0.99, category="cache")
                    for item in body["files"]
                ]
            return json.dumps({"results": results})

    config = ClassifierConfig(max_retries=0, retry_backoff=0)
    run_scan(source, tmp_path / "out", enable_ai=True, ai_client=Client(), ai_config=config)
    assert kinds[0] == "folders"
    assert "files" in kinds
    with Database(tmp_path / "out" / "database" / "file_audit.sqlite") as db:
        rec = next(r for r in db.iter_files() if r.name == "trip.dat")
        assert db.get_meta("folders_judged") == "1"
    assert rec.evidence["folder_role"]["role"] == "user_content"
    assert rec.list_ == "1"
    assert any("folder holds user content (trip notes)" in reason for reason in rec.reasons)
    report = (tmp_path / "out" / "classification.md").read_text(encoding="utf-8")
    assert "Folder pass: 1 of 1 folders got a role" in report
```

In `tests/test_scan_control.py::test_pipeline_phases_follow_the_scan`, change the second expected list (the AI run with the `Down` client) to:

```python
    assert heard.phases == [
        "counting",
        "inventory",
        "content",
        "installation",
        "folders",
    ]
```

- [ ] **Step 2: Run them to verify they fail**

Run: `... pytest ... tests/test_folders.py::test_scan_runs_the_folder_pass_first_and_files_carry_the_role tests/test_scan_control.py::test_pipeline_phases_follow_the_scan`
Expected: FAIL — `kinds[0] == "files"` / phases end with `manual_review, classification`.

- [ ] **Step 3: Wire it into the controller** — in `src/partition_auditor/controller.py`:

Change the engine import to:

```python
from .engine import DecisionContext, decide_all, decided_without_model, load_rules
```

and add below the classifier import:

```python
from .folders import run_folder_pass
```

Replace the block from `_log_phase(log, "installation")` up to and including the `decide_all(...)` call with:

```python
            _log_phase(log, "installation")
            t0 = time.perf_counter()
            _checkpoint(control, "installation")
            write_installation(db, output_path)
            locations = [row["install_location"] for row in db.list_installed_apps() if row["install_location"]]
            timings["installation"] = time.perf_counter() - t0

            skip: set[str] = set()
            if enable_ai and mode == "full":
                # FINAL_PLAN §2: files the engine decides by rule never reach the model.
                skip = decided_without_model(
                    list(db.iter_files()), DecisionContext(rules=load_rules(), install_locations=locations)
                )
                _log_phase(log, "folders")
                t0 = time.perf_counter()
                _checkpoint(control, "folders")
                with_role, judged = run_folder_pass(
                    db,
                    config,
                    client,
                    skip_paths=skip,
                    on_progress=None if control is None and log is None else _classify_progress(control, log, "folders"),
                )
                db.set_meta("folders_judged", str(judged))
                db.set_meta("folders_with_role", str(with_role))
                timings["folders"] = time.perf_counter() - t0

            _log_phase(log, "classify")
            t0 = time.perf_counter()
            _checkpoint(control, "manual_review")
            _apply_manual_review(db)
            if enable_ai and mode == "full":
                _checkpoint(control, "classification")
                classify_records(
                    db,
                    config,
                    client,
                    output=output_path,
                    on_progress=None if control is None and log is None else _classify_progress(control, log),
                    skip_paths=skip,
                )
                _checkpoint(control, "manual_review")
                _apply_manual_review(db)
            timings["classify"] = time.perf_counter() - t0

            _log_phase(log, "decide")
            t0 = time.perf_counter()
            _checkpoint(control, "decisions")
            records = list(db.iter_files())
            decide_all(records, DecisionContext(rules=load_rules(), install_locations=locations))
```

(Keep whatever follows `decide_all(...)` unchanged. If the existing code between these lines differs from the old version shown in this plan's Task 6 description, keep its extra lines and only add the new ones.)

Change `_classify_progress` to take the phase name:

```python
def _classify_progress(control: ScanControl | None, log: ConsoleLog | None, phase: str = "classification"):
    """Model batches report `(done, total)` for the pass that is running."""

    def progress(done: int, total: int) -> None:
        if control is not None:
            control.checkpoint(phase)
            control.set_phase_progress(done, total)
        if log is not None:
            log.tick(files=done, errors=0, total=total)

    return progress
```

- [ ] **Step 4: Report the folder counts** — in `src/partition_auditor/classifier.py`, `_write_report`, directly after the `lines = [ ... ]` list literal, add:

```python
    judged = db.get_meta("folders_judged")
    if judged is not None:
        with_role = db.get_meta("folders_with_role") or "0"
        lines[4:4] = [f"Folder pass: {with_role} of {judged} folders got a role; the rest have no folder context.", ""]
```

- [ ] **Step 5: Run the tests, then the whole suite**

Run: `... pytest ... tests/test_folders.py tests/test_scan_control.py` then `... pytest ... --ignore=tests/test_scale.py`
Expected: all pass, 2 skipped. `test_scan_fails_and_stays_resumable_when_the_model_client_is_unreachable` must still pass (the folder pass now raises first; the scan is still marked interrupted).

- [ ] **Step 6: Lint and commit**

Run: `.venv/Scripts/ruff check src/partition_auditor/controller.py src/partition_auditor/classifier.py src/partition_auditor/folders.py tests/test_folders.py tests/test_scan_control.py` — fix only errors in lines you changed.

```bash
git add src/partition_auditor/controller.py src/partition_auditor/classifier.py tests/test_folders.py tests/test_scan_control.py
git commit -m "Run the folder pass before the file passes and report its counts" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 7: Docs

**Files:**
- Modify: `README.md`, `Docs/FINAL_PLAN.md`, `Docs/superpowers/specs/2026-12-18-folder-pass-design.md`

- [ ] **Step 1: README** — in the long scan paragraph in `README.md`, directly after the sentence that ends `...stops the scan with the server's message before the disk is read.`, insert:

```text
Files that the rules decide on their own (system files, caches, temp files, the recycle bin) are never sent to the model. Before the file passes, a folder pass asks the pass-2 model once per folder what the folder is as a whole (`user_content`, `reproducible`, `mixed` or `unknown`, a short description, and the names of unique items), from file and subfolder names, sizes and dates only. Each file's prompt carries its folder's role and the roles of up to two folders above it. The role never moves a file to List 2: a model `DELETE` in a `user_content` folder, or of a file the folder pass named unique, stays REVIEW with the reason `folder holds user content (...)`. Folder answers are cached, so a resumed scan does not ask about an unchanged folder again; `classification.md` says how many folders got a role.
```

- [ ] **Step 2: FINAL_PLAN** — in `Docs/FINAL_PLAN.md`, at the end of section `### 6.3 Pool C — ambiguous, routed to AI` (before the next `###` heading), add:

```markdown
**Folder pass (2026-12).** Before the file passes, the pass-2 model sees each folder that holds a Pool B/C file once, as a listing of names, sizes and dates, and returns its role (`user_content`, `reproducible`, `mixed`, `unknown`), a short description and the unique items. The role is context in every file prompt and a brake: it can hold a model DELETE for review, never move a file to List 2. Pool A files are not sent to the model at all. Design: `Docs/superpowers/specs/2026-12-18-folder-pass-design.md`.
```

- [ ] **Step 3: Align the spec with what was built** — in `Docs/superpowers/specs/2026-12-18-folder-pass-design.md`:
  - In the input example, replace `{"name": "data.pak", "size": 123456, "mtime": 1199145600.0}` with `{"name": "data.pak", "size": 123456, "modified": "2008-01-01"}`.
  - In the output example and bullets, delete `"confidence": 0.9` and any mention of `confidence` (the brake has no threshold, so it is not asked for).
  - Replace the bullet "The file's own folder role (`{role, what, named_unique}`) is stored in `evidence["folder_role"]`; the engine reads it from there." with "The file's own folder role (`{role, what, named_unique}`) and its ancestor roles are stored in `evidence["folder_role"]` and `evidence["ancestor_roles"]`; the prompt and the engine read them from there."
  - Change `Status: approved design, not implemented.` to `Status: implemented.`

- [ ] **Step 4: Commit**

```bash
git add README.md Docs/FINAL_PLAN.md Docs/superpowers/specs/2026-12-18-folder-pass-design.md Docs/superpowers/plans/2026-12-18-folder-pass.md
git commit -m "Document the folder pass and the rule-decided files that skip the model" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 8: Verification on real data (done by the coordinating session, not a subagent)

Needs the GNAI key from Hermes, which stays in the coordinating session.

- [ ] Full suite and ruff on all changed files.
- [ ] `F:\Test_Folder` through GNAI (`--model deepseek-v4.1-flash-1017 --model-pass2 kimi-k3.1-pro --no-resume`): compare List 1 with the previous run (26 entries), the `Keywords/` consistency, and the request count (folder requests + file requests).
- [ ] A synthetic tree in `%LOCALAPPDATA%\Temp\dk-folder-pass-src`: a Visual Studio project (`Dll1/Dll1.cpp`, `Dll1/Dll1.vcxproj`, `Dll1/Release/Dll1.pdb`), a game (`Games/Heroes3/data.pak`, `Games/Heroes3/save/slot1.sav`), a photo folder (`Photos/2019 Trip/IMG_0001.jpg` ...), and `Downloads/setup_tool.zip`. Check the folder roles in the database and where each file landed.
