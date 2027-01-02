"""Calibration helpers for folder-first Jev labels (Task 0.6).

Subcommands:
  count   — how many folders a scan would ask about (nothing is sent)
  sample  — stratified CSV for the owner to label
  score   — ask Jev about labelled rows and print owner×Jev bands, plus the
            Stage 2 gate verdict; repeat --out/--labels to combine audits

No scan writes; reads only ``<out>/database/file_audit.sqlite``.
"""

from __future__ import annotations

import argparse
import contextlib
import csv
import statistics
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from partition_auditor.classifier import _in_order
from partition_auditor.db import Database
from partition_auditor.engine import RuleSet, load_rules
from partition_auditor.folder_tree import FolderNode, build_tree, jev_state
from partition_auditor.jev import _CRITERIA, _INSTRUCTIONS
from partition_auditor.walk_policy import WalkPolicy, default_walk_policy

PLANNED_ASK_GROUPS: tuple[str, ...] = (
    "documents",
    "multimedia",
    "design",
    "keys",
    "financial",
    "mail",
    "databases",
    "archives",
)
EXTENDED_ASK_GROUPS: tuple[str, ...] = PLANNED_ASK_GROUPS + ("code", "text_like")

# size_total buckets for stratified sampling (bytes)
_SIZE_BUCKETS: tuple[tuple[int, int | None, str], ...] = (
    (0, 1_000_000, "lt_1MB"),
    (1_000_000, 10_000_000, "1_10MB"),
    (10_000_000, 100_000_000, "10_100MB"),
    (100_000_000, 1_000_000_000, "100MB_1GB"),
    (1_000_000_000, None, "ge_1GB"),
)

_BANDS: tuple[tuple[str, Callable[[float | None], bool]], ...] = (
    ("ge_0.90", lambda c: c is not None and c >= 0.90),
    ("0.70_0.90", lambda c: c is not None and 0.70 <= c < 0.90),
    ("lt_0.70", lambda c: c is not None and c < 0.70),
    ("none", lambda c: c is None),
)

_OWNER_VALUES = frozenset({"private", "reproducible", "mixed"})
CSV_COLUMNS = ("rel_path", "path", "files_total", "size_total", "top_exts", "owner")


@dataclass
class CountReport:
    planned: int
    with_code_text: int
    askable: int
    askable_rel_paths: list[str] = field(default_factory=list)
    planned_rel_paths: list[str] = field(default_factory=list)
    extended_rel_paths: list[str] = field(default_factory=list)
    skipped_rel_paths: list[str] = field(default_factory=list)


@dataclass
class ScoreReport:
    bands: dict[str, Counter]
    median_latency_s: float
    max_latency_s: float
    input_tokens: int
    output_tokens: int
    rows: int
    gate_violations: list[dict] = field(default_factory=list)
    per_audit: list[tuple[str, int]] = field(default_factory=list)


def audit_db_path(out: Path | str) -> Path:
    return Path(out) / "database" / "file_audit.sqlite"


def load_tree_from_out(out: Path | str) -> dict[str, FolderNode]:
    path = audit_db_path(out)
    if not path.is_file():
        raise FileNotFoundError(f"audit database not found: {path}")
    with Database(path) as db:
        records = list(db.iter_files())
    return build_tree(records)


def _segments(rel: str) -> list[str]:
    return [part.casefold() for part in rel.replace("\\", "/").split("/") if part]


def is_skipped(
    rel: str,
    *,
    rules: RuleSet | None = None,
    policy: WalkPolicy | None = None,
) -> bool:
    """Folders the folder-first pass must not ask about."""
    rules = rules or load_rules()
    policy = policy or default_walk_policy()
    if rel == "":
        return True
    parts = _segments(rel)
    if not parts:
        return True
    recycle = rules.recycle_bin.casefold()
    system = rules.system_volume.casefold()
    if parts[0] == recycle or parts[0] == system:
        return True
    return any(part in policy.meta_only_dir_names for part in parts)


def askable_nodes(
    tree: dict[str, FolderNode],
    *,
    rules: RuleSet | None = None,
    policy: WalkPolicy | None = None,
) -> list[FolderNode]:
    rules = rules or load_rules()
    policy = policy or default_walk_policy()
    nodes: list[FolderNode] = []
    for rel, node in tree.items():
        if is_skipped(rel, rules=rules, policy=policy):
            continue
        if node.files_total <= 0:
            continue
        nodes.append(node)
    nodes.sort(key=lambda n: n.rel_path.casefold())
    return nodes


def _exts_for_groups(rules: RuleSet, groups: tuple[str, ...]) -> frozenset[str]:
    found: set[str] = set()
    for name in groups:
        found.update(rules.groups.get(name, ()))
    return frozenset(found)


def folder_matches_exts(node: FolderNode, exts: frozenset[str]) -> bool:
    return any(ext.casefold() in exts for ext in node.by_ext)


def count_folders(out: Path | str, *, rules: RuleSet | None = None, policy: WalkPolicy | None = None) -> CountReport:
    rules = rules or load_rules()
    policy = policy or default_walk_policy()
    tree = load_tree_from_out(out)
    skipped = sorted(
        rel for rel in tree if is_skipped(rel, rules=rules, policy=policy) or tree[rel].files_total <= 0
    )
    askable = askable_nodes(tree, rules=rules, policy=policy)
    planned_exts = _exts_for_groups(rules, PLANNED_ASK_GROUPS)
    extended_exts = _exts_for_groups(rules, EXTENDED_ASK_GROUPS)
    planned = [n for n in askable if folder_matches_exts(n, planned_exts)]
    extended = [n for n in askable if folder_matches_exts(n, extended_exts)]
    return CountReport(
        planned=len(planned),
        with_code_text=len(extended),
        askable=len(askable),
        askable_rel_paths=[n.rel_path for n in askable],
        planned_rel_paths=[n.rel_path for n in planned],
        extended_rel_paths=[n.rel_path for n in extended],
        skipped_rel_paths=skipped,
    )


def _size_bucket(size: int) -> str:
    for low, high, name in _SIZE_BUCKETS:
        if size < low:
            continue
        if high is None or size < high:
            return name
    return _SIZE_BUCKETS[-1][2]


def _top_level(rel: str) -> str:
    return rel.split("/", 1)[0] if rel else ""


def _top_exts(node: FolderNode, limit: int = 5) -> str:
    ranked = sorted(node.by_ext.items(), key=lambda item: (-item[1][0], item[0]))
    return ";".join(ext for ext, _ in ranked[:limit])


def write_sample(out: Path | str, to: Path | str, *, n: int = 100) -> Path:
    """Write a stratified CSV of askable folders with an empty owner column.

    The scan root is always included when it holds files: its loose files
    (photos, documents in the top folder) would otherwise never be judged.
    ``n`` is the total number of rows, root included.
    """
    if n < 1:
        raise ValueError("n must be >= 1")
    rules = load_rules()
    policy = default_walk_policy()
    tree = load_tree_from_out(out)
    nodes = askable_nodes(tree, rules=rules, policy=policy)
    root = tree.get("")
    root_asked = root is not None and root.files_total > 0
    buckets: dict[tuple[str, str], list[FolderNode]] = defaultdict(list)
    for node in nodes:
        key = (_top_level(node.rel_path), _size_bucket(node.size_total))
        buckets[key].append(node)
    for key, group in buckets.items():
        group.sort(key=lambda node: (node.rel_path.casefold(), node.path.casefold()))
    # Round-robin across strata so top-level and size spread.
    keys = sorted(buckets)
    picked: list[FolderNode] = [root] if root_asked else []
    seen: set[str] = set()
    while len(picked) < n and keys:
        progressed = False
        next_keys: list[tuple[str, str]] = []
        for key in keys:
            group = buckets[key]
            while group and group[0].rel_path in seen:
                group.pop(0)
            if not group:
                continue
            node = group.pop(0)
            picked.append(node)
            seen.add(node.rel_path)
            progressed = True
            if group:
                next_keys.append(key)
            if len(picked) >= n:
                break
        keys = next_keys
        if not progressed:
            break
    dest = Path(to)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for node in picked:
            writer.writerow(
                {
                    "rel_path": node.rel_path,
                    "path": node.path,
                    "files_total": node.files_total,
                    "size_total": node.size_total,
                    "top_exts": _top_exts(node),
                    "owner": "",
                }
            )
    return dest


def _default_sdk(model: str, api_key: str | None = None):
    from typesafe_sdk import RetryPolicy, TypeSafeClient

    return TypeSafeClient(model=model, api_key=api_key, retry=RetryPolicy(max_retries=0))


def _choice_question():
    from typesafe_sdk import Choice

    return Choice(instructions=_INSTRUCTIONS, criteria=_CRITERIA)


def _band_name(confidence: float | None) -> str:
    for name, match in _BANDS:
        if match(confidence):
            return name
    return "none"


def _read_labelled_rows(labels: Path) -> list[dict[str, str]]:
    with labels.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    missing = [name for name in CSV_COLUMNS if rows and name not in rows[0]]
    if missing:
        raise ValueError(f"labels CSV missing columns: {', '.join(missing)}")
    labelled = []
    for row in rows:
        owner = (row.get("owner") or "").strip().casefold()
        if not owner:
            continue
        if owner not in _OWNER_VALUES:
            raise ValueError(f"invalid owner {row.get('owner')!r} for {row.get('rel_path')!r}")
        labelled.append({**row, "owner": owner})
    if not labelled:
        raise ValueError("labels CSV has no rows with owner filled (private|reproducible|mixed)")
    return labelled


def _as_list(value):
    if isinstance(value, (str, Path)):
        return [value]
    return list(value)


def score_labels(
    out: Path | str | list[Path | str],
    labels: Path | str | list[Path | str],
    *,
    sdk=None,
    model: str = "jev-latest",
    api_key: str | None = None,
    timeout: float = 60.0,
    parallel_requests: int = 1,
    print_report: bool = True,
) -> ScoreReport:
    """Ask Jev for each labelled folder; print owner×role per confidence band.

    `out` and `labels` may each be one path or matching lists (one pair per audit);
    the bands, latencies and token counts of all audits are summed.
    `parallel_requests` (1-8) sends that many folder requests at once; results are
    still counted in CSV order.
    """
    outs = _as_list(out)
    label_paths = _as_list(labels)
    if len(outs) != len(label_paths):
        raise ValueError("each audit --out needs its own --labels CSV")
    workers = min(8, max(1, int(parallel_requests)))
    client = sdk if sdk is not None else _default_sdk(model, api_key=api_key)
    question = _choice_question()
    bands: dict[str, Counter] = {name: Counter() for name, _ in _BANDS}
    latencies: list[float] = []
    input_tokens = 0
    output_tokens = 0
    total_rows = 0
    gate_violations: list[dict] = []
    per_audit: list[tuple[str, int]] = []
    items: list[tuple[str, dict[str, str], dict]] = []
    for out_dir, labels_path in zip(outs, label_paths):
        tree = load_tree_from_out(out_dir)
        rows = _read_labelled_rows(Path(labels_path))
        per_audit.append((str(out_dir), len(rows)))
        total_rows += len(rows)
        for row in rows:
            rel = row["rel_path"]
            if rel not in tree:
                raise KeyError(f"folder {rel!r} from labels is not in the audit tree {out_dir}")
            items.append((str(out_dir), row, jev_state(tree[rel], tree)))

    def ask(item: tuple[str, dict[str, str], dict]):
        _out_dir, _row, state = item
        started = time.perf_counter()
        response = client.system_one(state=state, questions={"role": question}, model=model, timeout=timeout)
        return response, time.perf_counter() - started

    with contextlib.closing(_in_order(ask, items, workers)) as replies:
        for (out_dir, row, _state), result in replies:
            response, elapsed = result()
            latencies.append(elapsed)
            rel = row["rel_path"]
            answer = response.choices.get("role")
            role = getattr(answer, "choice", None) if answer is not None else None
            if not isinstance(role, str):
                role = "unknown"
            confidence = getattr(answer, "confidence", None) if answer is not None else None
            if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
                confidence = None
            else:
                confidence = float(confidence)
                if not 0.0 <= confidence <= 1.0:
                    confidence = None
            bands[_band_name(confidence)][(row["owner"], role)] += 1
            if row["owner"] in {"private", "mixed"} and role == "reproducible" and confidence is not None and confidence >= 0.90:
                gate_violations.append(
                    {
                        "audit": out_dir,
                        "rel_path": rel,
                        "owner": row["owner"],
                        "role": role,
                        "confidence": confidence,
                    }
                )
            usage = getattr(response, "usage", None)
            if usage is not None:
                inp = getattr(usage, "input_tokens", None)
                outp = getattr(usage, "output_tokens", None)
                if isinstance(inp, int):
                    input_tokens += inp
                if isinstance(outp, int):
                    output_tokens += outp
    report = ScoreReport(
        bands=bands,
        median_latency_s=float(statistics.median(latencies)) if latencies else 0.0,
        max_latency_s=max(latencies) if latencies else 0.0,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        rows=total_rows,
        gate_violations=gate_violations,
        per_audit=per_audit,
    )
    if print_report:
        _print_score(report, latencies)
    return report


def _print_score(report: ScoreReport, latencies: list[float]) -> None:
    print(f"scored_rows={report.rows}")
    for audit, count in report.per_audit:
        print(f"audit {audit}: rows={count}")
    for band, _ in _BANDS:
        counter = report.bands[band]
        print(f"\nband {band}:")
        if not counter:
            print("  (empty)")
            continue
        owners = sorted({owner for owner, _ in counter})
        roles = sorted({role for _, role in counter})
        header = "owner\\jev".ljust(16) + "".join(role.ljust(16) for role in roles)
        print(f"  {header}")
        for owner in owners:
            cells = "".join(str(counter.get((owner, role), 0)).ljust(16) for role in roles)
            print(f"  {owner.ljust(16)}{cells}")
    if report.gate_violations:
        print(f"\ngate: FAILED — {len(report.gate_violations)} private/mixed folder(s) got reproducible >= 0.90:")
        for item in report.gate_violations:
            print(
                f"  [{item['audit']}] {item['rel_path']} ({item['owner']}) "
                f"role={item['role']} confidence={item['confidence']:.2f}"
            )
    else:
        print("\ngate: PASSED — no private/mixed folder got reproducible >= 0.90")
    print(f"\nmedian_latency_s={report.median_latency_s:.4f}")
    print(f"max_latency_s={report.max_latency_s:.4f}")
    if latencies:
        slowest = sorted(enumerate(latencies), key=lambda item: item[1], reverse=True)[:5]
        print("slowest_requests_s=" + ", ".join(f"{idx}:{secs:.4f}" for idx, secs in slowest))
    print(f"input_tokens={report.input_tokens}")
    print(f"output_tokens={report.output_tokens}")
    print(f"tokens={report.input_tokens + report.output_tokens}")


def _print_count(report: CountReport) -> None:
    print(f"askable={report.askable}")
    print(f"planned_ask_groups={report.planned}")
    print(f"planned_plus_code_text={report.with_code_text}")
    print(
        "groups_planned="
        + ",".join(PLANNED_ASK_GROUPS)
        + " | groups_extended="
        + ",".join(EXTENDED_ASK_GROUPS)
    )
    print(
        "note: askable is the upper bound when folders are unlabelled "
        "(Stage 2 asks every non-empty subfolder under an unlabelled parent)."
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="jev_calibrate", description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    count_p = sub.add_parser("count", help="Count askable folders for planned vs planned+code+text groups")
    count_p.add_argument("--out", required=True, type=Path, help="Audit output directory")

    sample_p = sub.add_parser("sample", help="Write a stratified CSV with an empty owner column")
    sample_p.add_argument("--out", required=True, type=Path)
    sample_p.add_argument("--to", required=True, type=Path, help="Destination CSV path")
    sample_p.add_argument("-n", type=int, default=100, help="Number of folders (default 100)")

    score_p = sub.add_parser("score", help="Ask Jev about owner-labelled folders and print a confusion table")
    score_p.add_argument(
        "--out",
        required=True,
        action="append",
        type=Path,
        help="Audit output directory; repeat once per audit, paired with --labels in order",
    )
    score_p.add_argument(
        "--labels",
        required=True,
        action="append",
        type=Path,
        help="CSV with owner filled; repeat once per audit, paired with --out in order",
    )
    score_p.add_argument("--model", default="jev-latest")
    score_p.add_argument("--timeout", type=float, default=60.0)
    score_p.add_argument(
        "--parallel-requests",
        type=int,
        default=1,
        help="Folder requests sent at once (1-8, default 1). A remote gateway may take 4; a local server gains nothing.",
    )

    args = parser.parse_args(argv)
    if args.cmd == "count":
        report = count_folders(args.out)
        _print_count(report)
        return 0
    if args.cmd == "sample":
        path = write_sample(args.out, args.to, n=args.n)
        print(f"wrote {path}")
        return 0
    if args.cmd == "score":
        score_labels(
            args.out,
            args.labels,
            model=args.model,
            timeout=args.timeout,
            parallel_requests=args.parallel_requests,
        )
        return 0
    parser.error(f"unknown command {args.cmd!r}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
