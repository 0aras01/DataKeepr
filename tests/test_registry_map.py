"""Offline application map (FINAL_PLAN.md §4.1 module 4, §5.2)."""

from io import BytesIO

from partition_auditor.registry_map import owner_of, parse_hive_bytes
from tests.hive_bytes import hive_bytes, key


def _software() -> bytes:
    uninstall = key(
        "Uninstall",
        key(
            "Foo",
            DisplayName="Foo App",
            DisplayVersion="1.2.3",
            Publisher="Contoso",
            InstallLocation=r"C:\Program Files\Foo",
        ),
        key(
            "Bar",
            DisplayName="Pióro",
            InstallLocation="D:\\Programy\\Pióro\\",
        ),
    )
    app_paths = key(
        "App Paths",
        key("note.exe", default=r"D:\Tools\Note\note.exe", Path=r"D:\Tools\Note"),
    )
    shared = key("SharedDLLs", dwords={r"C:\Windows\System32\shared.dll": 2})
    components = key(
        "RegisteredComponents",
        key("Widget", DisplayName="Widget", InstallLocation=r"C:\Program Files\Widget"),
    )
    current = key("CurrentVersion", uninstall, app_paths, shared, components)
    windows = key("Windows", current)
    microsoft = key("Microsoft", windows)
    return hive_bytes("ROOT", [microsoft], hive_name="SOFTWARE")


def test_uninstall_app_paths_shared_dlls_and_components():
    (
        apps,
        shared,
    ) = parse_hive_bytes(_software(), hive_label="SOFTWARE")
    by_name = {app.name: app for app in apps}
    assert by_name["Foo App"].version == "1.2.3"
    assert by_name["Foo App"].publisher == "Contoso"
    assert by_name["Foo App"].install_location == r"C:\Program Files\Foo"
    assert by_name["Pióro"].install_location == r"D:\Programy\Pióro"
    assert by_name["note.exe"].install_location == r"D:\Tools\Note"
    assert by_name["Widget"].install_location == r"C:\Program Files\Widget"
    assert [item.path for item in shared] == [r"C:\Windows\System32\shared.dll"]


def test_owner_matches_a_location_on_a_boundary_only():
    apps, _shared = parse_hive_bytes(_software(), hive_label="SOFTWARE")
    assert owner_of(apps, r"c:\program files\foo\bin\foo.exe").name == "Foo App"
    assert owner_of(apps, r"C:\Program Files\FooBar\foo.exe") is None
    assert owner_of(apps, r"D:\Programy\Pióro\dane\a.txt").name == "Pióro"
    assert owner_of(apps, r"D:\Tools\Note\note.exe").name == "note.exe"


def test_hive_bytes_round_trip_through_python_registry():
    from Registry.Registry import Registry as RegistryHive

    reg = RegistryHive(BytesIO(_software()))
    assert reg.root().subkey("Microsoft").name() == "Microsoft"
