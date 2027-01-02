"""Where the rules YAML files live, from a source checkout or from the built exe.

Order: `rules\\` next to DataKeepr.exe (so the owner can edit it), the copy bundled
inside the exe, the repository's `rules/` for a source checkout.
"""

from __future__ import annotations

import sys
from pathlib import Path


def rules_dir() -> Path:
    if getattr(sys, "frozen", False):
        next_to_exe = Path(sys.executable).resolve().parent / "rules"
        if next_to_exe.is_dir():
            return next_to_exe
        bundle = getattr(sys, "_MEIPASS", None)
        if bundle:
            bundled = Path(bundle) / "rules"
            if bundled.is_dir():
                return bundled
    return Path(__file__).resolve().parents[2] / "rules"
