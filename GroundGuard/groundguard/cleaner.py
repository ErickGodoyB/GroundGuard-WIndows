"""Limpieza: cuarentena del archivo infectado y restauracion del original.

Si Windows protege el archivo con permisos especiales (ACL), se intenta tomar
posesion (takeown) y conceder control total (icacls). Si aun asi esta en uso o
bloqueado, se programa la operacion para el proximo reinicio (MoveFileEx).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Callable, List, Optional, TypeVar

from .scanner import KIND_DROPPER, KIND_ORPHAN, Finding

try:
    import psutil  # type: ignore
except ImportError:  # psutil es opcional
    psutil = None

T = TypeVar("T")


@dataclass
class CleanResult:
    ok: bool
    message: str


def default_quarantine_dir() -> str:
    base = os.environ.get("PROGRAMDATA") or os.path.expanduser("~")
    return os.path.join(base, "GroundGuard", "Quarantine")


# ---------------------------------------------------------------- permisos

def set_normal_attrs(path: str) -> None:
    """Quita oculto/sistema/solo-lectura."""
    if sys.platform == "win32":
        import ctypes
        ctypes.windll.kernel32.SetFileAttributesW(path, 0x80)  # FILE_ATTRIBUTE_NORMAL
    else:
        try:
            os.chmod(path, 0o644)
        except OSError:
            pass


def _run(cmd: List[str]) -> None:
    try:
        subprocess.run(cmd, capture_output=True, timeout=30,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        pass


def take_ownership(path: str) -> bool:
    """Toma posesion del archivo, borra ACL explicitas (incluidos los 'denegar') y da
    control total a Administradores y al usuario actual. Requiere ser administrador."""
    if sys.platform != "win32":
        return False
    _run(["takeown", "/f", path])
    _run(["icacls", path, "/reset", "/c"])
    _run(["icacls", path, "/grant", "*S-1-5-32-544:F", "/c"])        # Administradores
    user = os.environ.get("USERNAME")
    if user:
        _run(["icacls", path, "/grant", f"{user}:F", "/c"])
    set_normal_attrs(path)
    return True


def with_access(path: str, fn: Callable[[], T]) -> T:
    """Ejecuta fn(); si falla por permisos: cierra procesos, quita atributos y,
    si hace falta, toma posesion del archivo y reintenta."""
    try:
        return fn()
    except PermissionError:
        pass
    kill_by_path(path)
    set_normal_attrs(path)
    try:
        return fn()
    except PermissionError:
        pass
    take_ownership(path)
    return fn()   # si vuelve a fallar, el OSError sube al llamador


def _movefile_on_reboot(src: str, dst: Optional[str], replace: bool = False) -> bool:
    if sys.platform != "win32":
        return False
    import ctypes
    flags = 0x4 | (0x1 if replace else 0)   # DELAY_UNTIL_REBOOT | REPLACE_EXISTING
    return bool(ctypes.windll.kernel32.MoveFileExW(src, dst, flags))


def schedule_restore_on_reboot(fakes: List[str], original: str, target: str) -> bool:
    """Para el proximo reinicio: borra las copias del virus y renombra original -> target."""
    for p in fakes + [original]:
        take_ownership(p)
    ok = all(_movefile_on_reboot(p, None) for p in fakes)
    return ok and _movefile_on_reboot(original, target, replace=True)


def kill_by_path(path: str) -> int:
    """Termina procesos cuyo ejecutable sea `path`. Devuelve cuantos."""
    if psutil is None:
        return 0
    killed = 0
    target = os.path.normcase(os.path.abspath(path))
    for p in psutil.process_iter(["exe"]):
        try:
            exe = p.info.get("exe")
            if exe and os.path.normcase(os.path.abspath(exe)) == target:
                p.kill()
                killed += 1
        except (psutil.Error, OSError):
            continue
    if killed:
        time.sleep(0.4)  # dar tiempo a que Windows suelte el archivo
    return killed


# --------------------------------------------------------------- cuarentena

def quarantine(path: str, sha256: str = "", qdir: Optional[str] = None) -> str:
    """Mueve `path` a cuarentena (reversible). Devuelve la ruta en cuarentena."""
    qdir = qdir or default_quarantine_dir()
    os.makedirs(qdir, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    tag = (sha256[:12] if sha256 else "nohash")
    dest = os.path.join(qdir, f"{stamp}_{tag}_{os.path.basename(path)}.quar")
    n = 1
    while os.path.exists(dest):
        dest = os.path.join(qdir, f"{stamp}_{tag}_{n}_{os.path.basename(path)}.quar")
        n += 1
    shutil.move(path, dest)
    with open(dest + ".json", "w", encoding="utf-8") as f:
        json.dump({"original_path": path, "sha256": sha256, "time": stamp}, f, indent=2)
    return dest


@dataclass
class QuarantineEntry:
    quar_path: str
    original_path: str
    sha256: str
    time: str


def list_quarantine(qdir: Optional[str] = None) -> list:
    qdir = qdir or default_quarantine_dir()
    out = []
    if not os.path.isdir(qdir):
        return out
    for name in sorted(os.listdir(qdir)):
        if not name.endswith(".quar"):
            continue
        qp = os.path.join(qdir, name)
        meta = {}
        try:
            with open(qp + ".json", encoding="utf-8") as f:
                meta = json.load(f)
        except (OSError, ValueError):
            pass
        out.append(QuarantineEntry(qp, meta.get("original_path", ""), meta.get("sha256", ""), meta.get("time", "")))
    return out


def restore_quarantine(e: QuarantineEntry) -> CleanResult:
    """Devuelve el archivo a su ruta original (sin sobrescribir nada)."""
    if not e.original_path:
        return CleanResult(False, "Sin ruta original registrada.")
    if os.path.exists(e.original_path):
        return CleanResult(False, f"Ya existe un archivo en {e.original_path}")
    try:
        os.makedirs(os.path.dirname(e.original_path), exist_ok=True)
        shutil.move(e.quar_path, e.original_path)
        try:
            os.remove(e.quar_path + ".json")
        except OSError:
            pass
        return CleanResult(True, f"Restaurado desde cuarentena: {e.original_path}")
    except OSError as ex:
        return CleanResult(False, f"No se pudo restaurar: {ex}")


def delete_quarantine(e: QuarantineEntry) -> CleanResult:
    try:
        os.remove(e.quar_path)
        try:
            os.remove(e.quar_path + ".json")
        except OSError:
            pass
        return CleanResult(True, f"Eliminado definitivamente: {os.path.basename(e.quar_path)}")
    except OSError as ex:
        return CleanResult(False, f"No se pudo eliminar: {ex}")


def empty_quarantine(qdir: Optional[str] = None) -> int:
    """Borra definitivamente todo lo que haya en cuarentena. Devuelve cuantos archivos .quar."""
    n = 0
    for e in list_quarantine(qdir):
        if delete_quarantine(e).ok:
            n += 1
    return n


# ------------------------------------------------------------------ limpieza

def _restore_from_q(q: str, src: str) -> None:
    try:
        shutil.move(q, src)
        os.remove(q + ".json")
    except OSError:
        pass


def _rename_over(src: str, dst: str) -> None:
    set_normal_attrs(src)
    os.replace(src, dst)


def _clean_pair(f: Finding, qdir: Optional[str]) -> CleanResult:
    fakes = [f.fake_path] + list(f.extra_fakes)
    done: list = []
    try:
        for p in fakes:
            kill_by_path(p)
            q = with_access(p, lambda p=p: quarantine(p, f.sha256, qdir))
            done.append((q, p))
        with_access(f.original_path, lambda: _rename_over(f.original_path, f.fake_path))
    except OSError as e:
        for q, p in reversed(done):          # no dejar el sistema peor
            _restore_from_q(q, p)
        if schedule_restore_on_reboot(fakes, f.original_path, f.fake_path):
            return CleanResult(True, f"Pendiente: se completara al reiniciar Windows ({f.fake_path})")
        return CleanResult(False, f"No se pudo restaurar {f.original_path}: {e}")
    return CleanResult(True, f"Restaurado: {f.fake_path}")


def _clean_orphan(f: Finding) -> CleanResult:
    # Solo des-ocultar y quitar la g; nunca sobrescribe nada.
    if os.path.exists(f.fake_path):
        return CleanResult(False, f"Ya existe {f.fake_path}; no se sobrescribe.")

    def op() -> None:
        set_normal_attrs(f.original_path)
        os.rename(f.original_path, f.fake_path)

    try:
        with_access(f.original_path, op)
    except OSError as e:
        take_ownership(f.original_path)
        if _movefile_on_reboot(f.original_path, f.fake_path):
            return CleanResult(True, f"Pendiente: se recuperara al reiniciar Windows ({f.fake_path})")
        return CleanResult(False, f"No se pudo recuperar {f.original_path}: {e}")
    return CleanResult(True, f"Recuperado: {f.fake_path}")


def _clean_dropper(f: Finding, qdir: Optional[str]) -> CleanResult:
    try:
        kill_by_path(f.fake_path)
        with_access(f.fake_path, lambda: quarantine(f.fake_path, f.sha256, qdir))
    except OSError as e:
        take_ownership(f.fake_path)
        if _movefile_on_reboot(f.fake_path, None):
            return CleanResult(True, f"Pendiente: Ground.exe se borrara al reiniciar ({f.fake_path})")
        return CleanResult(False, f"No se pudo mover {f.fake_path}: {e}")
    return CleanResult(True, f"Ground.exe en cuarentena: {f.fake_path}")


def clean_finding(f: Finding, qdir: Optional[str] = None) -> CleanResult:
    if f.kind == KIND_ORPHAN:
        return _clean_orphan(f)
    if f.kind == KIND_DROPPER or not f.original_path:
        return _clean_dropper(f, qdir)
    return _clean_pair(f, qdir)
