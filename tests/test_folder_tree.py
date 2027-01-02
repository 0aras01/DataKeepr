"""Folder totals (folder_tree.py). No network and no source writes."""

from partition_auditor.folder_tree import build_tree, jev_state
from partition_auditor.models import make_record


def _rec(rel: str, size: int = 1, *, is_dir: bool = False, mtime: float | None = None, ext: str | None = None, **kw):
    name = rel.rsplit("/", 1)[-1]
    if ext is None:
        ext = "" if is_dir or "." not in name else name.rsplit(".", 1)[-1].casefold()
    return make_record(
        path="D:\\" + rel.replace("/", "\\"),
        rel_path=rel,
        name=name,
        ext=ext,
        size=size,
        is_dir=is_dir,
        mtime=mtime,
        **kw,
    )


def test_totals_include_nested_folders():
    tree = build_tree(
        [
            _rec("", is_dir=True),
            _rec("A/a.txt", 10, mtime=100.0),
            _rec("A/B/b.dat", 20, mtime=200.0),
            _rec("A/B/C/c.bin", 30, mtime=300.0),
        ]
    )
    root = tree[""]
    a = tree["A"]
    assert (a.files_total, a.size_total) == (3, 60)
    assert a.oldest == 100.0 and a.newest == 300.0
    assert (root.files_total, root.size_total) == (3, 60)
    assert tree["A/B"].by_ext["dat"] == (1, 20)


def test_reparse_points_add_nothing():
    tree = build_tree(
        [
            _rec("", is_dir=True),
            _rec("Root/a.txt", 5),
            _rec("Junction/jump.txt", 50, is_reparse_point=True),
        ]
    )
    root = tree[""]
    assert (root.files_total, root.size_total) == (1, 5)


def test_an_empty_folder_has_zeros():
    tree = build_tree([_rec("Empty", is_dir=True)])
    node = tree["Empty"]
    assert (node.files_total, node.size_total, node.oldest, node.newest) == (0, 0, None, None)
    assert node.by_ext == {}


def test_output_is_order_independent():
    records = [
        _rec("", is_dir=True),
        _rec("Pics/IMG_1.jpg", 10, mtime=1.0),
        _rec("Pics/IMG_2.png", 20, mtime=2.0),
        _rec("Docs/notes.txt", 30, mtime=3.0),
    ]
    one = jev_state(build_tree(records)["Pics"], build_tree(records))
    import json

    key_one = json.dumps(one, sort_keys=True)
    two = jev_state(build_tree(list(reversed(records)))["Pics"], build_tree(list(reversed(records))))
    assert json.dumps(two, sort_keys=True) == key_one


def test_100000_synthetic_records_do_not_recurse():

    records = [_rec("", is_dir=True)]
    for i in range(100_000):
        records.append(_rec(f"d{i % 100}/f{i}.txt", i, mtime=float(i)))
    tree = build_tree(records)
    root = tree[""]
    assert root.files_total == 100_000
    assert root.size_total == sum(range(100_000))
    assert tree["d0"].files_total == 1000


def test_jev_state_shape():
    tree = build_tree(
        [
            _rec("", is_dir=True),
            _rec("App/x.dll", 10, mtime=100.0),
            _rec("App/y.dll", 20, mtime=200.0),
            _rec("App/sub/z.txt", 30, mtime=300.0),
        ]
    )
    state = jev_state(tree["App"], tree)
    assert set(state) == {
        "path",
        "size_total",
        "files_total",
        "oldest",
        "newest",
        "extensions",
        "files",
        "more_files",
        "subfolders",
        "more_subfolders",
    }
    assert state["size_total"] == 60
    assert state["files_total"] == 3
    assert state["oldest"] == "1970-01-01"
    assert state["newest"] == "1970-01-01"
    assert state["extensions"] == [{"ext": "dll", "files": 2, "bytes": 30}, {"ext": "txt", "files": 1, "bytes": 30}]
    assert state["files"] == [{"name": "x.dll", "size": 10, "date": "1970-01-01"}, {"name": "y.dll", "size": 20, "date": "1970-01-01"}]
    assert state["more_files"] == 0
    assert state["subfolders"][0]["name"] == "sub"
    assert state["subfolders"][0]["files"] == 1
    assert state["subfolders"][0]["bytes"] == 30


def test_jev_state_caps_file_names():
    tree = build_tree([_rec("", is_dir=True), *( _rec(f"Big/f{i}.dat", i) for i in range(200))])
    state = jev_state(tree["Big"], tree, max_names=50)
    assert len(state["files"]) == 50
    assert state["more_files"] == 150