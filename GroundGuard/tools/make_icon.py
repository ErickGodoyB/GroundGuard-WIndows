"""Genera assets/groundguard.ico (escudo verde con marca) a partir de groundguard/theme.py.

Uso:  python tools/make_icon.py
Solo hace falta volver a ejecutarlo si cambia el dibujo o el color del escudo.
"""
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from PyQt6.QtCore import QBuffer, QByteArray, QIODevice  # noqa: E402
from PyQt6.QtGui import QGuiApplication  # noqa: E402

from groundguard.theme import ACCENT, shield_image  # noqa: E402

SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)


def png_bytes(size: int) -> bytes:
    ba = QByteArray()
    buf = QBuffer(ba)
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    shield_image(ACCENT, size, "check").save(buf, "PNG")
    buf.close()
    return bytes(ba)


def main() -> None:
    _app = QGuiApplication(sys.argv)
    images = [png_bytes(s) for s in SIZES]
    # ICO con imagenes PNG dentro (valido desde Windows Vista)
    header = struct.pack("<HHH", 0, 1, len(SIZES))
    offset = 6 + 16 * len(SIZES)
    entries = b""
    for size, data in zip(SIZES, images):
        dim = 0 if size >= 256 else size
        entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    out = os.path.join(ROOT, "assets", "groundguard.ico")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "wb") as f:
        f.write(header + entries + b"".join(images))
    print(f"Icono generado: {out}")


if __name__ == "__main__":
    main()
