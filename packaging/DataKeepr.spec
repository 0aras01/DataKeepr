# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for the standalone DataKeepr.exe (one folder, console window).

Build with `python packaging/build.py` from the repository root. One-folder starts
faster than one-file and the console shows the page address and scan progress.

Bundle: the web page, the rules YAMLs, typesafe_sdk (lazy import in jev.py) and
win32com.shell (needed later for the Recycle Bin). An editable `rules/` folder is
copied next to the exe by build.py, so the owner can change the YAMLs.
"""

from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

ROOT = Path(SPECPATH).resolve().parent
SRC = ROOT / "src"

hiddenimports = [
    "win32com.shell",
    "win32com.shell.shell",
    "win32com.shell.shellcon",
    "win32timezone",
    "win32api",
    "win32file",
    "win32security",
    "winerror",
    "pythoncom",
    "pywintypes",
]
hiddenimports += collect_submodules("typesafe_sdk")
hiddenimports += collect_submodules("win32com.shell")

datas = [
    (str(SRC / "partition_auditor" / "web"), "partition_auditor/web"),
    (str(ROOT / "rules"), "rules"),
]
datas += collect_data_files("typesafe_sdk")

a = Analysis(
    [str(ROOT / "packaging" / "_entry.py")],
    pathex=[str(SRC)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "numpy", "pytest", "ruff"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="DataKeepr",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="DataKeepr",
)
