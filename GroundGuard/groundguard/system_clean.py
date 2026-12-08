"""Limpieza del sistema: Ground.exe en AppData, marca en el registro, autoinicio."""
from __future__ import annotations

import glob
import ntpath
import os
import struct
import sys
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple

from .cleaner import kill_by_path, psutil, quarantine, set_normal_attrs
from .scanner import sha256_file

IS_WIN = sys.platform == "win32"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
APP_RUN_NAME = "GroundGuard"

# Claves de registro desde las que Windows lanza programas al iniciar sesión
STARTUP_KEYS = (
    RUN_KEY,
    RUN_KEY + "Once",
    r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
)
STARTUP_SUBDIR = os.path.join("Microsoft", "Windows", "Start Menu", "Programs", "Startup")


def run_command_targets_ground(command: str) -> bool:
    """True si el ejecutable de una entrada Run se llama exactamente Ground.exe.
    Evita borrar entradas como 'Playground.exe' que solo contienen el texto."""
    cmd = os.path.expandvars(command.strip())
    if cmd.startswith('"'):
        exe = cmd[1:].split('"', 1)[0]
    else:
        i = cmd.lower().find(".exe")
        exe = cmd[: i + 4] if i >= 0 else cmd.split(" ", 1)[0]
    return ntpath.basename(exe).lower() == "ground.exe"


def ground_copies() -> List[str]:
    """Rutas donde suele estar el dropper Ground.exe."""
    found = set()
    appdata = os.environ.get("APPDATA")
    if appdata:
        found.add(os.path.join(appdata, "Ground.exe"))
    drive = os.environ.get("SystemDrive", "C:")
    found.update(glob.glob(os.path.join(drive + os.sep, "Users", "*", "AppData", "Roaming", "Ground.exe")))
    return sorted(p for p in found if os.path.isfile(p))


def known_hashes() -> List[str]:
    return [h for h in (sha256_file(p) for p in ground_copies()) if h]


def ground_running() -> bool:
    if psutil is None:
        return False
    for p in psutil.process_iter(["name"]):
        try:
            if (p.info.get("name") or "").lower() == "ground.exe":
                return True
        except psutil.Error:
            continue
    return False


def stop_ground_processes() -> int:
    """Termina cualquier Ground.exe en ejecucion (si no, reinfecta mientras limpias)."""
    n = 0
    if psutil is None:
        return n
    for p in psutil.process_iter(["name"]):
        try:
            if (p.info.get("name") or "").lower() == "ground.exe":
                p.kill()
                n += 1
        except psutil.Error:
            continue
    return n


# --- Programas de inicio -------------------------------------------------

def _lnk_wstr(data: bytes, pos: int) -> str:
    end = pos
    while end + 1 < len(data) and data[end:end + 2] != b"\0\0":
        end += 2
    return data[pos:end].decode("utf-16-le", "replace")


def _lnk_astr(data: bytes, pos: int) -> str:
    end = data.find(b"\0", pos)
    return data[pos:end if end >= 0 else len(data)].decode("latin-1")


def parse_lnk_target(data: bytes) -> Optional[str]:
    """Ruta del ejecutable al que apunta un acceso directo (.lnk), o None.

    Lee LinkInfo (ruta local), RELATIVE_PATH y el bloque de variables de entorno,
    que es donde queda la ruta cuando el acceso usa %APPDATA%."""
    try:
        if len(data) < 0x4C or data[:4] != b"\x4c\x00\x00\x00":
            return None
        flags = struct.unpack_from("<I", data, 0x14)[0]
        pos = 0x4C
        if flags & 0x01:                                    # HasLinkTargetIDList
            pos += 2 + struct.unpack_from("<H", data, pos)[0]
        target = None
        if flags & 0x02:                                    # HasLinkInfo
            size, hsize, liflags = struct.unpack_from("<III", data, pos)
            if liflags & 0x01:                              # VolumeIDAndLocalBasePath
                if hsize >= 0x24:
                    target = _lnk_wstr(data, pos + struct.unpack_from("<I", data, pos + 0x1C)[0])
                if not target:
                    target = _lnk_astr(data, pos + struct.unpack_from("<I", data, pos + 0x10)[0])
            pos += size
        unicode = bool(flags & 0x80)
        relative = None
        for bit in (0x04, 0x08, 0x10, 0x20, 0x40):          # NAME, RELATIVE_PATH, WORKING_DIR, ARGS, ICON
            if flags & bit:
                n = struct.unpack_from("<H", data, pos)[0]
                pos += 2
                raw = data[pos:pos + (n * 2 if unicode else n)]
                pos += len(raw)
                if bit == 0x08:
                    relative = raw.decode("utf-16-le" if unicode else "latin-1", "replace")
        env = None
        while pos + 8 <= len(data):                         # ExtraData
            bsize, sig = struct.unpack_from("<II", data, pos)
            if bsize < 4:
                break
            if sig == 0xA0000001 and bsize >= 0x314:        # EnvironmentVariableDataBlock
                env = _lnk_wstr(data, pos + 8 + 260)[:260] or _lnk_astr(data, pos + 8)[:260]
            pos += bsize
        return target or env or relative or None
    except (struct.error, IndexError):
        return None


@dataclass
class StartupEntry:
    """Algo que arranca Ground.exe al iniciar sesión."""
    where: str            # texto para el usuario: clave o carpeta
    name: str             # nombre del valor o del archivo
    command: str          # comando o destino
    path: str = ""        # archivo en la carpeta Inicio
    hive: int = 0         # valor de registro: colmena, clave y vista
    key: str = ""
    view: int = 0

    def describe(self) -> str:
        if self.path:
            return f"{self.path} → {self.command}" if self.command != self.path else self.path
        return f"{self.where}\\{self.name} → {self.command}"


def startup_folders() -> List[str]:
    """Carpetas Inicio: la del usuario actual, la de cada perfil y la común."""
    found = set()
    appdata = os.environ.get("APPDATA")
    if appdata:
        found.add(os.path.join(appdata, STARTUP_SUBDIR))
    drive = os.environ.get("SystemDrive", "C:")
    found.update(glob.glob(os.path.join(drive + os.sep, "Users", "*", "AppData", "Roaming", STARTUP_SUBDIR)))
    progdata = os.environ.get("ProgramData")
    if progdata:
        found.add(os.path.join(progdata, STARTUP_SUBDIR))
    seen, out = set(), []
    for d in sorted(found):
        if os.path.isdir(d) and os.path.normcase(d) not in seen:
            seen.add(os.path.normcase(d))
            out.append(d)
    return out


def _check_startup_file(path: str, hashes: Iterable[str]) -> Optional[str]:
    """Si el archivo de la carpeta Inicio lanza Ground.exe, devuelve a qué apunta."""
    name = os.path.basename(path).lower()
    if name == "ground.exe":
        return path
    if name.endswith(".lnk"):
        try:
            with open(path, "rb") as f:
                target = parse_lnk_target(f.read(1 << 20))
        except OSError:
            return None
        if target and ntpath.basename(target).lower() == "ground.exe":
            return target
        return None
    hashes = set(hashes)
    if hashes and name.endswith(".exe") and sha256_file(path) in hashes:
        return path
    return None


def _registry_locations() -> List[Tuple[int, str, str, int]]:
    import winreg
    locs = [(winreg.HKEY_CURRENT_USER, "HKCU", k, 0) for k in STARTUP_KEYS]
    for view, suffix in ((winreg.KEY_WOW64_64KEY, ""), (winreg.KEY_WOW64_32KEY, " (32 bits)")):
        locs += [(winreg.HKEY_LOCAL_MACHINE, "HKLM" + suffix, k, view) for k in STARTUP_KEYS]
    return locs


def find_startup_entries(hashes: Optional[Iterable[str]] = None) -> List[StartupEntry]:
    """Entradas de registro y archivos de la carpeta Inicio que arrancan Ground.exe."""
    hashes = list(hashes or [])
    out: List[StartupEntry] = []
    for folder in startup_folders():
        try:
            names = os.listdir(folder)
        except OSError:
            continue
        for n in names:
            p = os.path.join(folder, n)
            if os.path.isfile(p):
                target = _check_startup_file(p, hashes)
                if target:
                    out.append(StartupEntry(where=folder, name=n, command=target, path=p))
    if IS_WIN:
        import winreg
        seen = set()
        for hive, label, key, view in _registry_locations():
            try:
                with winreg.OpenKey(hive, key, 0, winreg.KEY_READ | view) as k:
                    i = 0
                    while True:
                        try:
                            vname, vdata, _ = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        i += 1
                        # En Windows de 32 bits las dos vistas son la misma clave
                        ident = (hive, key.lower(), vname, vdata)
                        if isinstance(vdata, str) and run_command_targets_ground(vdata) and ident not in seen:
                            seen.add(ident)
                            out.append(StartupEntry(where=f"{label}\\{key}", name=vname, command=vdata,
                                                    hive=hive, key=key, view=view))
            except OSError:
                continue
    return out


def remove_startup_entry(e: StartupEntry, qdir: Optional[str] = None) -> str:
    """Pone en cuarentena el archivo o borra el valor de registro. Lanza OSError si falla."""
    if e.path:
        kill_by_path(e.path)
        set_normal_attrs(e.path)
        quarantine(e.path, sha256_file(e.path), qdir)
        return f"Inicio: {e.path} en cuarentena"
    import winreg
    with winreg.OpenKey(e.hive, e.key, 0, winreg.KEY_SET_VALUE | e.view) as k:
        winreg.DeleteValue(k, e.name)
    return f"Registro: {e.where}\\{e.name} eliminado"


def clean_system(qdir: Optional[str] = None) -> List[str]:
    """Mata Ground.exe, lo pone en cuarentena y borra la marca y el inicio automático."""
    log: List[str] = []
    hashes = known_hashes()      # antes de mover las copias a cuarentena

    killed = stop_ground_processes()
    if killed:
        log.append(f"Procesos Ground.exe terminados: {killed}")

    for e in find_startup_entries(hashes):
        try:
            log.append(remove_startup_entry(e, qdir))
        except PermissionError:
            log.append(f"Sin permisos para quitar {e.describe()}: abre GroundGuard como administrador.")
        except OSError as err:
            log.append(f"No se pudo quitar {e.describe()}: {err}")

    for path in ground_copies():
        try:
            kill_by_path(path)
            set_normal_attrs(path)
            quarantine(path, sha256_file(path), qdir)
            log.append(f"En cuarentena: {path}")
        except OSError as e:
            log.append(f"No se pudo mover {path}: {e}")

    if IS_WIN:
        import winreg

        # Marca HKLM\SOFTWARE\Ground (vista de 64 y de 32 bits)
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, "SOFTWARE", 0,
                                    winreg.KEY_SET_VALUE | view) as k:
                    winreg.DeleteValue(k, "Ground")
                    log.append("Registro: HKLM\\SOFTWARE\\Ground eliminado")
            except PermissionError:
                log.append("Sin permisos de administrador para HKLM: abre GroundGuard como administrador.")
                break
            except OSError:
                pass

    if not log:
        log.append("Sistema limpio: no hay rastros de Ground.exe.")
    return log


# --- Inicio con Windows -------------------------------------------------

def is_autostart() -> bool:
    if not IS_WIN:
        return False
    import winreg
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):  # el instalador usa HKLM
        try:
            with winreg.OpenKey(hive, RUN_KEY) as k:
                winreg.QueryValueEx(k, APP_RUN_NAME)
                return True
        except OSError:
            continue
    return False


def _has_run_value(hive) -> bool:
    import winreg
    try:
        with winreg.OpenKey(hive, RUN_KEY) as k:
            winreg.QueryValueEx(k, APP_RUN_NAME)
            return True
    except OSError:
        return False


def set_autostart(enabled: bool, command: str) -> None:
    """Activa (en HKCU) o quita el inicio con Windows.

    El instalador escribe la entrada en HKLM. Quitarla requiere administrador: si no se
    puede, lanza PermissionError en vez de fallar en silencio."""
    if not IS_WIN:
        return
    import winreg
    if enabled:
        if _has_run_value(winreg.HKEY_LOCAL_MACHINE):
            return   # ya arranca con Windows por la entrada del instalador
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, APP_RUN_NAME, 0, winreg.REG_SZ, command)
        return
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        if not _has_run_value(hive):
            continue
        try:
            with winreg.OpenKey(hive, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, APP_RUN_NAME)
        except PermissionError:
            raise PermissionError(
                "El inicio con Windows lo configuró el instalador (HKLM). "
                "Abre GroundGuard como administrador para desactivarlo.") from None
