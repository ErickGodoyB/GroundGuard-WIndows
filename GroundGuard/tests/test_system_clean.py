import struct

import pytest

from groundguard import system_clean
from groundguard.system_clean import find_startup_entries, parse_lnk_target, run_command_targets_ground


@pytest.mark.parametrize("cmd", [
    r"C:\Users\ana\AppData\Roaming\Ground.exe",
    r'"C:\Users\ana\AppData\Roaming\Ground.exe" /silent',
    r"C:\Users\ana\AppData\Roaming\GROUND.EXE -x",
    r"Ground.exe",
])
def test_run_entry_pointing_to_ground_is_detected(cmd):
    assert run_command_targets_ground(cmd)


@pytest.mark.parametrize("cmd", [
    r"C:\Games\Playground.exe",
    r'"C:\Program Files\GroundGuard\GroundGuard.exe" --minimized',
    r'"C:\Tools\launcher.exe" C:\Users\ana\AppData\Roaming\Ground.exe',
    r"C:\Tools\underground.exe",
])
def test_run_entry_not_flagged_for_lookalikes(cmd):
    assert not run_command_targets_ground(cmd)


# --- accesos directos (.lnk) -------------------------------------------

def make_lnk(base_path: str = "", relative: str = "") -> bytes:
    """Acceso directo mínimo según MS-SHLLINK: LinkInfo con ruta local y/o RELATIVE_PATH."""
    flags = 0x80                                    # IsUnicode
    body = b""
    if base_path:
        flags |= 0x02                               # HasLinkInfo
        volume = struct.pack("<IIII", 0x11, 3, 0, 0x10) + b"\0"
        base = base_path.encode("latin-1") + b"\0"
        hsize = 0x1C
        base_off = hsize + len(volume)
        suffix_off = base_off + len(base)
        size = suffix_off + 1
        body += struct.pack("<IIIIIII", size, hsize, 1, hsize, base_off, 0, suffix_off)
        body += volume + base + b"\0"
    if relative:
        flags |= 0x08                               # HasRelativePath
        body += struct.pack("<H", len(relative)) + relative.encode("utf-16-le")
    header = struct.pack("<I", 0x4C) + b"\0" * 16 + struct.pack("<I", flags) + b"\0" * (0x4C - 24)
    return header + body + b"\0\0\0\0"


def test_lnk_local_base_path():
    data = make_lnk(base_path=r"C:\Users\ana\AppData\Roaming\Ground.exe")
    assert parse_lnk_target(data) == r"C:\Users\ana\AppData\Roaming\Ground.exe"


def test_lnk_relative_path_only():
    assert parse_lnk_target(make_lnk(relative=r"..\..\..\..\..\Ground.exe")).endswith("Ground.exe")


@pytest.mark.parametrize("data", [b"", b"no es un lnk", make_lnk(base_path="C:\\x.exe")[:0x50]])
def test_lnk_garbage_does_not_crash(data):
    parse_lnk_target(data)


# --- carpeta Inicio ----------------------------------------------------

@pytest.fixture
def startup_dir(tmp_path, monkeypatch):
    d = tmp_path / "Startup"
    d.mkdir()
    monkeypatch.setattr(system_clean, "startup_folders", lambda: [str(d)])
    monkeypatch.setattr(system_clean, "IS_WIN", False)      # sin registro real en los tests
    return d


def test_startup_folder_entries(startup_dir):
    (startup_dir / "Ground.exe").write_bytes(b"MZ copia")
    (startup_dir / "actualizador.lnk").write_bytes(make_lnk(base_path=r"C:\Users\ana\AppData\Roaming\Ground.exe"))
    (startup_dir / "Playground.lnk").write_bytes(make_lnk(base_path=r"C:\Games\Playground.exe"))
    (startup_dir / "desktop.ini").write_text("[.ShellClassInfo]")
    names = sorted(e.name for e in find_startup_entries())
    assert names == ["Ground.exe", "actualizador.lnk"]


def test_startup_renamed_copy_found_by_hash(startup_dir):
    (startup_dir / "svc.exe").write_bytes(b"MZ mismo contenido que Ground.exe")
    h = system_clean.sha256_file(str(startup_dir / "svc.exe"))
    assert [e.name for e in find_startup_entries([h])] == ["svc.exe"]
    assert find_startup_entries([]) == []
