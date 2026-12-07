"""Offline registry application map (FINAL_PLAN.md §4.1 module 4, §5.2).

Hives are read into memory from a read-only descriptor and parsed with
python-registry. The tool never calls `reg load` and never writes a hive.
"""

from __future__ import annotations

import io
from dataclasses import dataclass

from Registry.Registry import Registry as RegistryHive
from Registry.Registry import RegistryValueNotFoundException
from Registry.RegistryParse import RegistryException

from .readonly_io import read_bytes

_UNINSTALL = "uninstall"
_APP_PATHS = "app paths"
_SHARED = "shareddlls"
_COMPONENTS = "registeredcomponents"


@dataclass(frozen=True)
class InstalledApp:
    name: str
    version: str | None
    publisher: str | None
    install_location: str | None
    hive: str
    key_path: str


@dataclass(frozen=True)
class SharedDll:
    path: str
    hive: str


def is_app_hive(rel_path: str) -> bool:
    """SOFTWARE and per-user NTUSER.DAT, the hives named in §4.1."""
    parts = _parts(rel_path)
    if parts == ["windows", "system32", "config", "software"]:
        return True
    return len(parts) == 3 and parts[0] == "users" and parts[2] == "ntuser.dat"


def parse_hive_file(path: str, *, hive_label: str | None = None) -> tuple[list[InstalledApp], list[SharedDll]]:
    return parse_hive_bytes(read_bytes(path), hive_label=hive_label or path)


def parse_hive_bytes(data: bytes, *, hive_label: str) -> tuple[list[InstalledApp], list[SharedDll]]:
    reg = RegistryHive(io.BytesIO(data))
    apps: list[InstalledApp] = []
    shared: list[SharedDll] = []
    _walk(reg.root(), reg.root().name(), hive_label, apps, shared)
    return apps, shared


def owner_of(apps: list[InstalledApp], path: str) -> InstalledApp | None:
    """The installed app with the longest install location that contains `path`.

    `C:\\Program Files\\Foo` does not own `C:\\Program Files\\FooBar\\...`.
    """
    best: InstalledApp | None = None
    best_len = -1
    for app in apps:
        location = app.install_location
        if not location:
            continue
        if _is_under(path, location) and len(_norm(location)) > best_len:
            best = app
            best_len = len(_norm(location))
    return best


def _walk(key, path: str, hive: str, apps: list[InstalledApp], shared: list[SharedDll]) -> None:
    name = key.name().casefold()
    if name == _UNINSTALL:
        for child in key.subkeys():
            apps.append(_app_from_uninstall(child, f"{path}\\{child.name()}", hive))
        return
    if name == _APP_PATHS:
        for child in key.subkeys():
            app = _app_from_app_path(child, f"{path}\\{child.name()}", hive)
            if app is not None:
                apps.append(app)
        return
    if name in {_SHARED, _COMPONENTS}:
        for value in key.values():
            if _looks_like_path(value.name()):
                shared.append(SharedDll(path=value.name(), hive=hive))
        for child in key.subkeys():
            if _sz(child, "DisplayName") or _sz(child, "InstallLocation"):
                apps.append(_app_from_uninstall(child, f"{path}\\{child.name()}", hive))
        return
    for child in key.subkeys():
        _walk(child, f"{path}\\{child.name()}", hive, apps, shared)


def _app_from_uninstall(key, path: str, hive: str) -> InstalledApp:
    display = _sz(key, "DisplayName") or key.name()
    location = _sz(key, "InstallLocation")
    if location:
        location = location.rstrip("\\/")
    return InstalledApp(
        name=display,
        version=_sz(key, "DisplayVersion"),
        publisher=_sz(key, "Publisher"),
        install_location=location or None,
        hive=hive,
        key_path=path,
    )


def _app_from_app_path(key, path: str, hive: str) -> InstalledApp | None:
    directory = _sz(key, "Path")
    exe = _sz(key, "(default)") or _default_value(key)
    if directory:
        location = directory.rstrip("\\/")
    elif exe:
        location = _parent_dir(exe)
    else:
        return None
    return InstalledApp(
        name=key.name() or exe or "App Paths",
        version=None,
        publisher=None,
        install_location=location,
        hive=hive,
        key_path=path,
    )


def _default_value(key) -> str | None:
    try:
        value = key.value("(default)")
    except RegistryValueNotFoundException:
        return None
    return _text(value.value())


def _sz(key, name: str) -> str | None:
    try:
        value = key.value(name)
    except RegistryValueNotFoundException:
        return None
    return _text(value.value())


def _text(value) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.replace("\x00", "").strip()
    return text or None


def _looks_like_path(name: str) -> bool:
    return ":\\" in name or name.startswith("\\\\")


def _parent_dir(path: str) -> str | None:
    normalized = path.replace("/", "\\").rstrip("\\")
    if "\\" not in normalized:
        return None
    return normalized.rsplit("\\", 1)[0]


def _norm(path: str) -> str:
    return path.replace("/", "\\").rstrip("\\").casefold()


def _is_under(child: str, parent: str) -> bool:
    child_n = _norm(child)
    parent_n = _norm(parent)
    return child_n == parent_n or child_n.startswith(parent_n + "\\")


def _parts(rel_path: str) -> list[str]:
    return [part.casefold() for part in rel_path.replace("\\", "/").split("/") if part]


def is_parse_error(exc: BaseException) -> bool:
    return isinstance(exc, (OSError, RegistryException, ValueError))
