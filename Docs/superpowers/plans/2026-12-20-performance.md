# Performance Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Cut the two costs that dominate a real scan, PDF text extraction and waiting for one model answer at a time, and make the remaining model time measurable.

**Architecture:** One parameter in the PDF extractor. A counter around the chat client whose totals go to `logs/scan.log` and `summary.json`. A small thread pool that keeps several model requests in flight while the main thread alone writes SQLite and reports progress. The pipeline order does not change.

**Tech Stack:** Python 3.12 stdlib (`concurrent.futures`, `threading`, `ctypes`), pdfminer.six (installed), pytest, ruff.

**Status:** done, checked against the code on 2026-12-21.
- Task 1, PDF text without text-box grouping: `0e32384`. `LAParams(boxes_flow=None)` is in `content.py`; `test_pdf_text_skips_the_slow_text_box_grouping` passes.
- Task 2, request counters: `31e7949`. `RequestStats` and `MeasuredClient` are in `classifier.py`; `model_requests` is written to `summary.json` and `logs/scan.log` by `controller.py`; `test_every_request_is_counted_with_its_failure_and_phase` and `test_the_summary_counts_the_model_requests` pass.
- Task 3, several requests in flight: `13e9c89`, measured in `b2ad9d1`. `_in_order`, `parallel_requests` (clamped 1-8) and `Retry-After` (`LLMUnreachable.retry_after`, at most 60 s) are used by both file passes and by `folders.run_folder_pass`. `UrllibChatClient._send` takes `json_mode` as an argument and `_json_mode` changes only after the retry returned (the two JSON-mode fallback tests pass). The setting is in the CLI (`scan` and `ui`), `scan_session.py` (validated 1-8) and the web form (`scan-parallel-requests`). Measured: 198 s with one request and 60 s with 4 on a synthetic 102-file tree (FINAL_PLAN section 16, Stage 5).
- Task 4, peak memory: `bb6736c`. `peak_memory_mb` is in `benchmark.py`; 774.1 MB at 100,000 files was measured again on 2026-12-21.
- Task 5, documentation: `9add4be` (README and FINAL_PLAN sections 8 and 16).
- The full test suite passes. The "see it fail first" steps were not re-run; the tests exist and pass.
- Follow-up measurements are in the pull request `performance-followup`; none of the "Later" items was started, see the table.
---

## Baseline (measured 2026-12-20)

F:\D, 326 files in 51 folders, phase timings from `summary.json`:

| Phase | Fresh scan (F:\D_OUT) | Cached model answers (F:\D_OUT_facts) |
|---|---|---|
| walk | 0.2 s | 0.2 s |
| enrich (content) | 44.9 s | 44.0 s |
| folders (model) | 32.9 s | 0.1 s |
| classify (model) | 425.0 s | 17.4 s |
| decide | 0.1 s | 0.1 s |
| report | 0.6 s | 0.5 s |

- **Content pass.** A cProfile run of a scan of F:\D without the model:
  - 98% of the content pass is pdfminer's layout analysis on 9 PDFs (17 pages). The cost is in `LTLayoutContainer.group_textboxes`, which is quadratic in text boxes.
  - With `LAParams(boxes_flow=None)` the same 9 PDFs take 4.5 s instead of 41.5 s.
  - The extracted text has the same length. In two files the first 2 KB hold the paragraphs in another order (word overlap 0.63 and 0.77); the other seven are identical.
- **Stopping PDF reading once the 2 KB sample is full** gave nothing: 5.2 s against 4.6 s, because the cost is in the first page. Not planned.
- **Model phase.**
  - In the fresh scan the model answered 184 files in pass 1, and 107 of them (58%) again in pass 2. That is 291 file answers in 425 s.
  - `_run_pass` and `run_folder_pass` send a request only after the previous one has returned.
- **Without the model,** every phase grows linearly. `partition-auditor benchmark --files 20000 --full` took 34 s (586 files/s): walk 13.4 s, enrich 16.5 s, decide 2.4 s, report 0.9 s. At 100,000 files that is about 3 minutes. Not a priority.
- **Open question.** With every answer cached, classify still took 15–17 s. Task 2 shows which requests those were.

**Expected result on F:\D:**
- the content pass drops from 44 s to about 7 s (Task 1);
- the model phases become about 4× shorter with 4 requests in flight, if the endpoint allows it (Task 3, measured with Task 2).

## Conventions for every task

- **Branch:** `performance`, from `master` once #15–#17 are merged (from `hardening` until then). The shell is Git Bash in `F:\Repos\DataKeepr`.
- **Tests:** `.venv/Scripts/python -m pytest -q -p no:cacheprovider <targets>`, and the whole suite before each commit.
- **Lint:** `.venv/Scripts/python -m ruff check .` must stay clean.
- **Commit messages:** an imperative subject and a body that says why. Nothing about AI and no `Co-Authored-By` trailer (owner rule). Push only when the owner asks.
- **The scanned source is never written.** A measurement scan writes into a fresh temporary folder, which is deleted afterwards because it holds the owner's file names and samples.

## File structure

| File | Change |
|---|---|
| `src/partition_auditor/content.py` | `_pdf`: `LAParams(boxes_flow=None)` |
| `src/partition_auditor/classifier.py` | `RequestStats`, `MeasuredClient`; `retry_after` on `LLMUnreachable`; `parallel_requests` in `ClassifierConfig`; `_in_order` helper; `_run_pass` keeps N batches in flight; the JSON-mode fallback of `UrllibChatClient` becomes safe across threads |
| `src/partition_auditor/folders.py` | `run_folder_pass` uses `_in_order`; `_ask` honours `retry_after` |
| `src/partition_auditor/controller.py` | wraps the client in `MeasuredClient`, writes the totals to the log and `summary.json` |
| `src/partition_auditor/cli.py`, `scan_session.py`, `ui.py` | `--parallel-requests` and the "Parallel requests" form field |
| `src/partition_auditor/benchmark.py` | `peak_memory_mb` in `benchmark.json` |
| `README.md`, `Docs/FINAL_PLAN.md` | the option and the measured numbers |

---

### Task 1: PDF text without the quadratic text-box grouping

**Files:**
- Modify: `src/partition_auditor/content.py` (`_pdf`, the `extract_text` call)
- Test: `tests/test_content.py`

- [x] **Step 1: Write the failing test** at the end of `tests/test_content.py` (the module already has the `_pdf(text)` PDF builder):

```python
def test_pdf_text_skips_the_slow_text_box_grouping(monkeypatch):
    # pdfminer's hierarchical grouping is quadratic in text boxes: 41.5 s of a 44 s content pass on 9 real PDFs.
    from pdfminer.layout import LTLayoutContainer

    from partition_auditor import content as content_module

    def grouping(self, *args, **kwargs):
        raise AssertionError("group_textboxes ran")

    monkeypatch.setattr(LTLayoutContainer, "group_textboxes", grouping)
    result = content_module._pdf(_pdf("Umowa najmu lokalu"), {})
    assert result.status == "full"
    assert "Umowa najmu lokalu" in result.sample
```

- [x] **Step 2: Run it and see it fail.**
  Run: `.venv/Scripts/python -m pytest -q -p no:cacheprovider tests/test_content.py -k slow_text_box`
  Expected: FAIL with `AssertionError: group_textboxes ran`. This was checked on today's code on 2026-12-20.

- [x] **Step 3: Implement.** In `_pdf`, import `LAParams` next to `extract_text` and pass it:

```python
    from pdfminer.high_level import extract_text
    from pdfminer.layout import LAParams
    ...
    stream.seek(0)
    # boxes_flow=None skips the quadratic text-box grouping: 41.5 s -> 4.5 s on 9 real PDFs, same text.
    layout = LAParams(boxes_flow=None)
    text = (extract_text(stream, maxpages=MAX_PDF_PAGES, laparams=layout) or "").replace("\x0c", "\n").strip()
```

- [x] **Step 4: Run `tests/test_content.py`, then the whole suite.** Expected: PASS.

- [x] **Step 5: Measure.** Scan F:\D without the model into a temporary folder, then delete the folder:

```bash
OUT=$(mktemp -d -t dkperf.XXXXXX) && .venv/Scripts/partition-auditor.exe scan F:/D --out "$OUT/scan" --no-ai --no-resume | tail -2; rm -rf "$OUT"
```

  Expected: `enrich=` about 7 s (it was 44 s). Put both numbers in the commit body.

- [x] **Step 6: Commit** with the message `Read PDF text without the slow text-box grouping`.
  The body says that some PDFs now give their paragraphs in another order, so the model is asked about those files again on the next scan, because the cache key includes the sample.

---

### Task 2: Count model requests and the time they take

**Why:** without numbers there is no way to choose the batch size or the number of parallel requests, or to explain the 17 s of classify with a full cache.

**Files:**
- Modify: `src/partition_auditor/classifier.py` (new `RequestStats`, `MeasuredClient`)
- Modify: `src/partition_auditor/controller.py`:
  - wrap the client where `client = ai_client or UrllibChatClient(config)` is set;
  - set `stats.phase` before the folder pass and before classify;
  - write the totals next to the phase timings (`_append_timing_log`, `_merge_summary_timings`).
- Test: `tests/test_classifier.py`, `tests/test_scan_control.py`

- [x] **Step 1: Write the failing unit test** in `tests/test_classifier.py`, and import `LLMTimeout`, `MeasuredClient` and `RequestStats` from `partition_auditor.classifier`:

```python
def test_every_request_is_counted_with_its_failure_and_phase():
    class Flaky:
        calls = 0

        def complete(self, *, model, messages, timeout):
            Flaky.calls += 1
            if Flaky.calls == 1:
                raise LLMTimeout("no answer within 1 s")
            return "{}"

    stats = RequestStats()
    client = MeasuredClient(Flaky(), stats)
    stats.phase = "folders"
    with pytest.raises(LLMTimeout):
        client.complete(model="m1", messages=[], timeout=1)
    stats.phase = "classify"
    client.complete(model="m1", messages=[], timeout=1)
    public = stats.public()
    assert public["requests"] == 2
    assert public["failed"] == {"LLMTimeout": 1}
    assert public["by_model"] == {"m1": 2}
    assert public["by_phase"] == {"folders": 1, "classify": 1}
    assert public["seconds"] >= 0 and public["slowest_s"] >= 0
```

- [x] **Step 2: Write the failing end-to-end test** in `tests/test_scan_control.py`. It reuses that module's `_files(tmp_path)` helper; also import `ClassifierConfig` from `partition_auditor.classifier`:

```python
def test_the_summary_counts_the_model_requests(tmp_path: Path):
    source, output = _files(tmp_path)
    (source / "a.txt").write_text("hello", encoding="utf-8")
    seen = []

    class Client:
        def complete(self, *, model: str, messages, timeout: float) -> str:
            body = json.loads(messages[-1]["content"])
            seen.append("folders" if "folders" in body else "files")
            if "folders" in body:
                roles = [{"path": item["path"], "role": "unknown", "what": "", "unique": []} for item in body["folders"]]
                return json.dumps({"results": roles})
            return json.dumps({"results": []})  # invalid for every file: counted, and the files stay REVIEW

    run_scan(source, output, enable_ai=True, ai_client=Client(), ai_config=ClassifierConfig(max_retries=0))
    summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
    assert summary["model_requests"]["requests"] == len(seen)
    assert summary["model_requests"]["by_phase"]["folders"] == seen.count("folders")
    log = (output / "logs" / "scan.log").read_text(encoding="utf-8")
    assert f"model requests={len(seen)}" in log
```

- [x] **Step 3: Run both tests and see them fail.** Expected: ImportError for `MeasuredClient`, then a `KeyError: 'model_requests'`.

- [x] **Step 4: Implement** in `classifier.py`:

```python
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
```

  Then make these changes in `controller.py`:
  - `stats = RequestStats()` and `client = MeasuredClient(ai_client or UrllibChatClient(config), stats)`. The `check_endpoint` probe is then counted under phase `""`; rename that key to `"check"` by setting `stats.phase = "check"` before the probe.
  - Set `stats.phase = "folders"` and `stats.phase = "classify"` before the two model phases.
  - Append `model requests={n} failed={dict} seconds={s} slowest={s}` to `logs/scan.log`.
  - Add `"model_requests": stats.public()` in `_merge_summary_timings` whenever the model was enabled.

- [x] **Step 5: Run both tests, then the whole suite.** Expected: PASS.

- [x] **Step 6: Commit** with the message `Count model requests and their time in the log and summary`.

---

### Task 3: Several model requests in flight

**Why:** the model phases are 91% of a fresh scan (458 of 504 s on F:\D), and they wait for one answer at a time.

**Behaviour:**
- `parallel_requests` defaults to 1, which keeps today's behaviour exactly. A local single-GPU model server gains nothing from more; scans through a remote gateway can use 4.
- Worker threads only call the model. The scan's own thread keeps doing every SQLite write, every progress report, and every pause and stop check.
- Answers are applied in batch order.
- When a request still fails as unreachable after its retries, or the owner stops the scan:
  - batches not yet sent are cancelled;
  - requests already running end on their own timeout;
  - their answers are dropped.
- HTTP 429 and 503 with `Retry-After: <seconds>` wait that long (at most 60 s) before the next attempt, instead of the fixed back-off.

**Files:**
- Modify: `src/partition_auditor/classifier.py`, changing:
  - `ClassifierConfig` (`parallel_requests`, clamped 1–8);
  - `LLMUnreachable`, which gets `retry_after`;
  - `UrllibChatClient.complete`;
  - `_ask_attempts`;
  - `_run_pass`;
  - new `_in_order`.
- Modify: `src/partition_auditor/folders.py` (`run_folder_pass` loop, `_ask` back-off)
- Modify: `src/partition_auditor/cli.py`, `scan_session.py`, `ui.py`, `README.md` (the setting)
- Test: `tests/test_classifier.py`, `tests/test_scan_ui.py`

- [x] **Step 1: Write the failing tests** in `tests/test_classifier.py`. Add `import threading` and import `_in_order` and `LLMUnreachable`:

```python
def test_answers_come_back_in_batch_order():
    results = [(batch, result()) for batch, result in _in_order(lambda batch: batch * 10, [1, 2, 3, 4, 5], workers=2)]
    assert results == [(1, 10), (2, 20), (3, 30), (4, 40), (5, 50)]


def test_several_batches_are_in_flight_at_once(tmp_path: Path):
    records = [
        make_record(path=f"D:\\n{i}.txt", rel_path=f"n{i}.txt", name=f"n{i}.txt", ext="txt", size=4) for i in range(6)
    ]
    db = _store(tmp_path, *records)
    together = threading.Barrier(3, timeout=5)  # passes only when three requests wait at once
    lock = threading.Lock()
    running = peak = 0

    class Concurrent:
        def complete(self, *, model, messages, timeout):
            nonlocal running, peak
            with lock:
                running += 1
                peak = max(peak, running)
            try:
                together.wait()
                path = json.loads(messages[1]["content"])["files"][0]["path"]
                return _response([_payload(path, confidence=0.97)])
            finally:
                with lock:
                    running -= 1

    writers = set()
    upsert = db.upsert_file

    def recording(rec):
        writers.add(threading.current_thread().name)
        upsert(rec)

    db.upsert_file = recording
    classify_records(db, ClassifierConfig(batch_size=1, parallel_requests=3), Concurrent())
    assert peak == 3
    assert writers == {threading.main_thread().name}
    assert all(rec.ai and rec.ai.get("complete") for rec in db.iter_files() if not rec.is_dir)
    db.close()


def test_a_busy_server_is_given_the_time_it_asks_for(tmp_path: Path, monkeypatch):
    note = make_record(path=r"D:\note.txt", rel_path="note.txt", name="note.txt", ext="txt", size=4)
    db = _store(tmp_path, note)
    waits = []
    monkeypatch.setattr("partition_auditor.classifier.time.sleep", waits.append)

    class Busy:
        calls = 0

        def complete(self, *, model, messages, timeout):
            Busy.calls += 1
            if Busy.calls == 1:
                raise LLMUnreachable("HTTP Error 429: Too Many Requests", retry_after=7)
            return _response([_payload(note.path, confidence=0.97)])

    classify_records(db, ClassifierConfig(retry_backoff=1.0), Busy())
    assert waits == [7]
    db.close()
```

  In `tests/test_scan_ui.py`, extend the command-line settings test so that `parallel_requests` behaves like `temperature_pass2`:
  - 4 is accepted;
  - 0 and 9 give 400 with "parallel_requests must be from 1 to 8";
  - the runner receives `ai_config.parallel_requests == 4`.

  Extend the page test so the page has `id="scan-parallel-requests"`.

- [x] **Step 2: Run them and see them fail.** Expected: ImportError for `_in_order`, then `TypeError` for the `parallel_requests` and `retry_after` keywords.

- [x] **Step 3: Implement `_in_order`** in `classifier.py` (import `ThreadPoolExecutor` from `concurrent.futures`, `deque` from `collections`, `islice` from `itertools`):

```python
def _in_order(ask, batches, workers: int):
    """Yield (batch, result) in batch order; result() returns the answer or raises.

    With workers > 1 that many requests run ahead in threads. The threads only ask the
    model; the caller alone writes the database. Closing the generator cancels batches
    not yet sent; requests already running end on their own timeout and are dropped.
    """
    if workers <= 1:
        for batch in batches:
            yield batch, lambda batch=batch: ask(batch)
        return
    pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="dk-model")
    try:
        upcoming = iter(batches)
        pending = deque((batch, pool.submit(ask, batch)) for batch in islice(upcoming, workers))
        while pending:
            batch, future = pending.popleft()
            pending.extend((more, pool.submit(ask, more)) for more in islice(upcoming, 1))
            yield batch, future.result
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
```

- [x] **Step 4: Use it in `_run_pass`.** Replace the `for batch in batches:` loop header and the `_ask` call. The loop body stays as it is, from `if parsed is None:` on:

```python
    ask = functools.partial(_ask, model=model, pass_no=pass_no, config=config, client=client, siblings=siblings)
    with contextlib.closing(_in_order(ask, batches, config.parallel_requests)) as answers:
        for batch, result in answers:
            if on_progress is not None:
                more = len(batch) - 1
                on_progress(done, total, batch[0].path + (f" (+{more} more in this batch)" if more else ""))
            parsed = result()
            ...  # unchanged
```

  Use the same shape in `folders.run_folder_pass`:
  - build the chunks with `[queue[i : i + FOLDERS_PER_REQUEST] for i in range(0, len(queue), FOLDERS_PER_REQUEST)]`;
  - use `ask = lambda chunk: _ask([item for _, item, _ in chunk], model, config, client)`;
  - keep the loop body.

- [x] **Step 5: `Retry-After`.**
  - `LLMUnreachable.__init__(self, message: str = "", *, retry_after: float | None = None)` stores `self.retry_after`. The two subclasses inherit it.
  - In `UrllibChatClient.complete`, for `exc.code in (429, 503)`, read `exc.headers.get("Retry-After")`. A plain number of seconds becomes `retry_after`; an HTTP date is ignored. Raise `LLMUnreachable(detail, retry_after=...)`.
  - In `_ask_attempts` and in `folders._ask`, the sleep becomes:

```python
            wait = config.retry_backoff * (2**attempt)
            if exc.retry_after:
                wait = max(wait, min(exc.retry_after, 60.0))
            if wait > 0:
                time.sleep(wait)
```

- [x] **Step 6: Make the JSON-mode fallback thread-safe.** Today `complete` sets `self._json_mode = False` before the retry and back to `True` if the retry is refused too. Two threads can flip it under each other.
  - Move the request code into `_send(self, model, messages, timeout, *, json_mode: bool) -> str`.
  - On HTTP 400/404/422/501 while `json_mode` is on, call `_send(..., json_mode=False)` once.
  - Set `self._json_mode = False` only after that retry returned.
  - A refused retry propagates and leaves the attribute untouched.
  - The existing fallback tests must pass unchanged.

- [x] **Step 7: The setting.**
  - `ClassifierConfig.parallel_requests: int = 1`, clamped to 1–8 in `__post_init__`.
  - `cli.py`: add `parser.add_argument("--parallel-requests", type=int, default=None, help="Model requests sent at once (1-8, default 1). A remote gateway may take 4; a local GPU server gains nothing.")` in `_add_scan_settings`. Add it to `_form_preset`, and pass `parallel_requests=args.parallel_requests` to `config_from_rules`.
  - `scan_session.py`:
    - `"parallel_requests": 1` in `_DEFAULT_SETTINGS`;
    - a `ScanSettings` field, included in `public()`;
    - validation that the value is from 1 to 8, with the message "parallel_requests must be from 1 to 8";
    - `_worker` passes it on.
  - `ui.py`:
    - after the "Pass 2 temperature" label: `<label title="Model requests sent at once. 1 = one after another.">Parallel requests <input id="scan-parallel-requests" type="number" min="1" max="8" value="1"></label>`;
    - add the field to `scanInputs`, saveLocal/restoreLocal (`parallelRequests`), `scanSettings()` (`parallel_requests`), the `applySettings` fields, and the AI-off disable list.
  - README: add `[--parallel-requests 4]` to both usage lines, and one paragraph.

- [x] **Step 8: Run the new tests, then the whole suite.** Expected: PASS.

- [x] **Step 9: Measure, with the owner's OK** because this sends file names and samples to the gateway again. Run a fresh scan of F:\D into a new output folder with the GNAI models of the last scan and `--parallel-requests 4`.
  Expected: folders plus classify well under the 458 s of F:\D_OUT. `model_requests.failed` shows whether the gateway answered 429.
  Write the numbers into the commit body or the PR.

- [x] **Step 10: Commit** with the message `Keep several model requests in flight`.

---

### Task 4: Peak memory in the benchmark, measured at 100,000 files

**Why:** `classify_records`, `run_folder_pass` and `decided_without_model` call `list(db.iter_files())`, and each record carries up to 2 KB of sample. FINAL_PLAN §16 Stage 5 asks for RAM numbers at 100,000+ files. Measure before changing anything.

**Files:**
- Modify: `src/partition_auditor/benchmark.py` (`_peak_memory_mb`, a `peak_memory_mb` key in the result, a line in `format_benchmark`)
- Test: `tests/test_benchmark.py`

- [x] **Step 1: Write the failing test** in `tests/test_benchmark.py`:

```python
def test_the_benchmark_reports_peak_memory(tmp_path: Path):
    result = run_benchmark(tmp_path / "bench", files=20)
    assert result["peak_memory_mb"] is None or result["peak_memory_mb"] > 0
    assert "peak_memory_mb" in json.loads((tmp_path / "bench" / "benchmark.json").read_text(encoding="utf-8"))
```

- [x] **Step 2: Run it and see it fail** with `KeyError: 'peak_memory_mb'`.

- [x] **Step 3: Implement:**

```python
def _peak_memory_mb() -> float | None:
    """Peak working set of this process on Windows, max RSS elsewhere; None when unknown."""
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
                (name, ctypes.c_size_t)
                for name in (
                    "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage",
                    "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage",
                )
            ]

        current = ctypes.windll.kernel32.GetCurrentProcess
        current.restype = wintypes.HANDLE
        info = ctypes.windll.psapi.GetProcessMemoryInfo
        info.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
        counters = Counters(cb=ctypes.sizeof(Counters))
        if not info(current(), ctypes.byref(counters), counters.cb):
            return None
        return round(counters.PeakWorkingSetSize / 2**20, 1)
    import resource

    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return round(peak / (2**20 if sys.platform == "darwin" else 2**10), 1)
```

- [x] **Step 4: Run the test, then the whole suite.** Expected: PASS.

- [x] **Step 5: Measure** with `OUT=$(mktemp -d -t dkbench.XXXXXX) && .venv/Scripts/partition-auditor.exe benchmark --out "$OUT/b" --files 100000 --full; rm -rf "$OUT"`.
  Record the files per second, phase times and peak memory in FINAL_PLAN §16 Stage 5.
  If the peak at 100,000 files is above about 1 GB, the "stream records" item under Later becomes the next task.

- [x] **Step 6: Commit** with the message `Report peak memory in the benchmark`.

---

### Task 5: Documentation

- [x] **Step 1:** README: the PDF note ("text order may differ from the page layout; the sample is for classification"), `--parallel-requests`, and where `model_requests` appears.
- [x] **Step 2:** FINAL_PLAN §8 (model concurrency and the request counters) and §16 Stage 5 (the numbers from Tasks 1, 3 and 4).
- [x] **Step 3:** Commit with the message `Describe the scan speed options and measurements`.

---

## Later, only if measurements ask for it

| Idea | Trigger |
|---|---|
| Start pass-2 requests while pass 1 still runs | Not started. After Task 3, if Task 2 shows an idle tail at the end of pass 1 |
| Stream records instead of `list(db.iter_files())` in classify, the folder pass and the decisions | Not needed at 100,000 files (774 MB, 2026-12-21). Peak memory from Task 4 too high at 100,000 files (scale the number to 1,000,000) |
| Content extraction in worker processes for PDF, DOCX and OCR | Not started; the real-disk content pass has not been shown to need it (synthetic content phase: 83 s at 100,000 files, dominated by file open and read calls). After Task 1, the content pass on a real disk is still long; threads do not help, the work is CPU-bound under the GIL |
| Store the REVIEW group at decide time | Not started. At 100,000 files the list and folder queries answer in 0.1-0.35 s (2026-12-21; the synthetic tree has one REVIEW file, so the per-REVIEW-row cost was not measured). List requests with more than 100,000 REVIEW files feel slow: about 1 s per 100,000 REVIEW files today (the `ponytail:` note in `ui.py`) |
| `report --out`, `--reports minimal\|full`, `--paths-from`, per-file extraction time limits | `report --out` is built; the others are not. Items of the older `Docs/scan-optimization-plan.md` that are not built yet |

## Owner decisions

1. **Default `parallel_requests`:** stays 1, so a local model server behaves as before; use `--parallel-requests 4` (or the form field) for a remote gateway.
2. **The two older optimization plans:** the duplicate was removed (2026-12-20). `Docs/scan-optimization-plan.md` now marks the items that are done and verified in the code (2026-12-21).

## Self-review

- **Coverage:** every measured cost has a task (PDF → 1; one request at a time → 3; unknown request time → 2; memory at scale → 4). The phases without the model are linear and stay out on purpose.
- **Names:**
  - `RequestStats`, `MeasuredClient`, `_in_order` and `parallel_requests` are used the same way in every step and test;
  - `retry_after` is a keyword-only argument of `LLMUnreachable` everywhere;
  - the test helpers (`_store`, `_response`, `_payload`, `make_record`, `_files`, `_pdf`) already exist in the named test modules.
