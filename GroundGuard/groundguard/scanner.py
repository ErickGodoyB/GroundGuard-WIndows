"""Deteccion de infecciones tipo Ground.exe / Grenam.

Patrones que busca:
  * g<nombre>.exe  -> exe ORIGINAL, renombrado y marcado oculto/sistema
  * <nombre>.exe   -> copia del infector (~534 KB) con el nombre original
  * Ground.exe     -> el dropper (suele vivir en %APPDATA%)
  * Cadenas        -> reinfecciones: X.exe, gX.exe y ggX.exe (el original es el ultimo)
  * Huerfanos      -> g<nombre>.exe oculto+sistema sin copia falsa al lado
"""
from __future__ import annotations

import hashlib
import os
import sys
import threading
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

# El infector pesa 534016 bytes; dejamos margen por variantes.
SIZE_MIN = 500_000
SIZE_MAX = 600_000

FILE_ATTRIBUTE_HIDDEN = 0x2
FILE_ATTRIBUTE_SYSTEM = 0x4
FILE_ATTRIBUTE_REPARSE_POINT = 0x400

KIND_PAIR = "par_infectado"
KIND_DROPPER = "ground_exe"
KIND_ORPHAN = "original_oculto"   # g<nombre>.exe oculto SIN copia falsa al lado

CONF_HIGH = "alta"
CONF_MEDIUM = "media"
CONF_LOW = "baja"


@dataclass
class Finding:
    kind: str
    fake_path: str                 # archivo infectado (copia del virus) / destino de restauracion
    original_path: Optional[str]   # g<nombre>.exe oculto con el original (None para el dropper)
    size: int
    sha256: str
    confidence: str
    extra_fakes: list = field(default_factory=list)   # copias del virus en una cadena de reinfeccion


def default_is_hidden(path: str) -> bool:
    """True si el archivo es oculto o de sistema (solo Windows)."""
    if sys.platform != "win32":
        return False
    try:
        attrs = os.stat(path).st_file_attributes  # type: ignore[attr-defined]
    except OSError:
        return False
    return bool(attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM))


def default_is_hidden_system(path: str) -> bool:
    """Oculto Y de sistema a la vez (asi deja el virus los originales). Solo Windows."""
    if sys.platform != "win32":
        return False
    try:
        attrs = os.stat(path).st_file_attributes  # type: ignore[attr-defined]
    except OSError:
        return False
    both = FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM
    return (attrs & both) == both


def is_pe(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"MZ"
    except OSError:
        return False


def _in_windows_dir(path: str) -> bool:
    win = os.environ.get("WINDIR")
    if not win:
        return False
    return os.path.normcase(os.path.abspath(path)).startswith(os.path.normcase(os.path.abspath(win)) + os.sep)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def _walk(root: str, cancel: Optional[threading.Event], stats: dict):
    """Recorre root sin seguir enlaces. Devuelve (carpeta, {nombre_lower: nombre_real}).
    Cuenta en stats['skipped'] las carpetas a las que no se pudo entrar."""
    stack = [root]
    while stack:
        if cancel is not None and cancel.is_set():
            return
        d = stack.pop()
        files: dict[str, str] = {}
        try:
            with os.scandir(d) as it:
                for e in it:
                    try:
                        if e.is_symlink():
                            continue
                        if e.is_dir(follow_symlinks=False):
                            if sys.platform == "win32":
                                st = e.stat(follow_symlinks=False)
                                if st.st_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT:  # type: ignore[attr-defined]
                                    continue
                            stack.append(e.path)
                        elif e.is_file(follow_symlinks=False):
                            files[e.name.lower()] = e.name
                    except OSError:
                        continue
        except OSError:
            stats["skipped"] = stats.get("skipped", 0) + 1
            continue
        yield d, files


def scan(
    paths: Iterable[str],
    known_hashes: Iterable[str] = (),
    is_hidden: Callable[[str], bool] = default_is_hidden,
    is_hidden_system: Callable[[str], bool] = default_is_hidden_system,
    on_progress: Optional[Callable[[str], None]] = None,
    cancel: Optional[threading.Event] = None,
    stats: Optional[dict] = None,
) -> list[Finding]:
    known = {h.lower() for h in known_hashes if h}
    stats = stats if stats is not None else {}
    stats.setdefault("dirs", 0)
    stats.setdefault("skipped", 0)

    findings: list[Finding] = []
    cands: list[dict] = []

    for root in paths:
        for d, files in _walk(root, cancel, stats):
            stats["dirs"] += 1
            if on_progress and stats["dirs"] % 200 == 0:
                on_progress(d)

            for lname, real in files.items():
                if not lname.endswith(".exe"):
                    continue

                # 1) Dropper Ground.exe
                if lname == "ground.exe":
                    p = os.path.join(d, real)
                    try:
                        size = os.path.getsize(p)
                    except OSError:
                        continue
                    if SIZE_MIN <= size <= SIZE_MAX:
                        digest = sha256_file(p)
                        conf = CONF_HIGH if digest in known else CONF_MEDIUM
                        findings.append(Finding(KIND_DROPPER, p, None, size, digest, conf))
                    continue

                if not lname.startswith("g") or len(lname) <= 5:
                    continue
                orig_lname = lname[1:]
                g_path = os.path.join(d, real)

                # 2) Huerfano: g<nombre>.exe oculto+sistema, sin <nombre>.exe al lado
                #    (p.ej. otro antivirus borro la copia falsa y dejo el original escondido)
                if orig_lname not in files:
                    if is_hidden_system(g_path) and is_pe(g_path) and not _in_windows_dir(d):
                        try:
                            gsize = os.path.getsize(g_path)
                        except OSError:
                            continue
                        findings.append(Finding(KIND_ORPHAN, os.path.join(d, real[1:]), g_path,
                                                gsize, "", CONF_LOW))
                    continue

                # 3) Candidato a par: <nombre>.exe del tamano del virus + g<nombre>.exe
                fake_path = os.path.join(d, files[orig_lname])
                try:
                    size = os.path.getsize(fake_path)
                except OSError:
                    continue
                if not (SIZE_MIN <= size <= SIZE_MAX):
                    continue
                cands.append({
                    "fake": fake_path, "g": g_path, "size": size,
                    "digest": sha256_file(fake_path),
                    "hidden": is_hidden(g_path), "extras": [],
                })

    # --- Cadenas de reinfeccion: X.exe, gX.exe (copia del virus), ggX.exe (original) ---
    by_fake = {os.path.normcase(c["fake"]): c for c in cands}
    consumed: set[str] = set()
    for c in cands:
        cur = c
        while True:
            nxt = by_fake.get(os.path.normcase(cur["g"]))
            if nxt is None or nxt is cur or nxt["digest"] != c["digest"]:
                break
            consumed.add(os.path.normcase(nxt["fake"]))
            c["extras"].append(nxt["fake"])
            c["g"], c["hidden"] = nxt["g"], nxt["hidden"]
            cur = nxt
    heads = [c for c in cands if os.path.normcase(c["fake"]) not in consumed]

    # --- Aceptar: g oculto, o (aunque el usuario lo haya des-ocultado) hash conocido
    #     o igual al de otro par oculto ---
    virus_hashes = known | {c["digest"] for c in heads if c["hidden"] and c["digest"]}
    pairs = []
    for c in heads:
        if c["hidden"] or (c["digest"] and c["digest"] in virus_hashes):
            conf = CONF_HIGH if c["digest"] in known else CONF_MEDIUM
            pairs.append(Finding(KIND_PAIR, c["fake"], c["g"], c["size"], c["digest"], conf, c["extras"]))
    findings.extend(pairs)

    # Varias copias identicas en el mismo escaneo => es el infector con seguridad.
    counts = Counter(f.sha256 for f in findings if f.sha256)
    for f in findings:
        if f.sha256 and counts[f.sha256] >= 2:
            f.confidence = CONF_HIGH
    return findings
