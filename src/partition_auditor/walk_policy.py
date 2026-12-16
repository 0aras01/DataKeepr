"""Early path / extension policy for deferred content opens during the walk.

Full inventory still lists every entry (unless a directory is pruned). File bytes
are opened only when `needs_content_open` says so — bulk system and package trees
stay metadata-only.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class WalkPolicy:
    """Names are matched case-insensitively against path segments or extensions."""

    meta_only_dir_names: frozenset[str]
    prune_dir_names: frozenset[str]
    meta_only_extensions: frozenset[str]


def default_walk_policy() -> WalkPolicy:
    """Defaults tuned for old Windows volumes and app trees (Electron, npm, git)."""
    return WalkPolicy(
        meta_only_dir_names=frozenset(
            {
                "winsxs",
                "installer",  # Windows\\Installer MSI cache
                "assembly",  # Windows\\assembly GAC
                "node_modules",
                ".git",
                "__pycache__",
                ".venv",
                "venv",
                "packages",  # NuGet / some vendor trees
                "bower_components",
            }
        ),
        # Empty by default: still inventory every path. Callers may enable prune.
        prune_dir_names=frozenset(),
        meta_only_extensions=frozenset(
            {
                "dll",
                "exe",
                "sys",
                "drv",
                "ocx",
                "cpl",
                "efi",
                "pak",  # Chromium/Electron locales
                "pdb",
                "lib",
                "a",
                "o",
                "obj",
                "so",
                "dylib",
                "msi",
                "cab",
                "mui",
                "nls",
                "cat",
                "manifest",
            }
        ),
    )


def should_prune_dir(name: str, policy: WalkPolicy) -> bool:
    return name.casefold() in policy.prune_dir_names


def _segments(rel_path: str) -> list[str]:
    return [part.casefold() for part in rel_path.replace("\\", "/").split("/") if part]


def under_meta_only_dir(rel_path: str, policy: WalkPolicy) -> bool:
    parts = _segments(rel_path)
    # Directory itself or any child under a meta-only segment.
    return any(part in policy.meta_only_dir_names for part in parts)


def needs_content_open(rel_path: str, name: str, ext: str, policy: WalkPolicy) -> bool:
    """Whether the walker should open file bytes for magic / hash / $I parse."""
    folded_name = name.casefold()
    parts = _segments(rel_path)
    # Recycle $I records need a small header read for the original path.
    if folded_name.startswith("$i") and "$recycle.bin" in parts:
        return True
    if ext.casefold() in policy.meta_only_extensions:
        return False
    if under_meta_only_dir(rel_path, policy):
        return False
    return True
