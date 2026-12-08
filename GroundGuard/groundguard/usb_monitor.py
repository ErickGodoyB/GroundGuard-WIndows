"""Deteccion de unidades que se conectan (pendrives, discos USB). Sin dependencias."""
from __future__ import annotations

import sys
from typing import Dict, List

DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3  # los discos USB externos suelen reportarse como "fijos"


def list_drives() -> Dict[str, int]:
    """{'E:\\': tipo} para unidades removibles y fijas. Vacio fuera de Windows."""
    if sys.platform != "win32":
        return {}
    import ctypes

    k32 = ctypes.windll.kernel32
    mask = k32.GetLogicalDrives()
    out: Dict[str, int] = {}
    for i in range(26):
        if mask & (1 << i):
            root = f"{chr(65 + i)}:\\"
            t = k32.GetDriveTypeW(root)
            if t in (DRIVE_REMOVABLE, DRIVE_FIXED):
                out[root] = t
    return out


class DriveWatcher:
    """Llama a poll() periodicamente; devuelve las unidades nuevas desde la ultima vez."""

    def __init__(self) -> None:
        self.known = set(list_drives())

    def poll(self) -> List[str]:
        current = set(list_drives())
        new = sorted(current - self.known)
        self.known = current
        return new
