"""Uso por consola:  python -m groundguard.cli RUTA [RUTA...] [--clean]"""
from __future__ import annotations

import argparse
import sys

from .cleaner import clean_finding
from .scanner import scan
from .system_clean import clean_system, find_startup_entries, known_hashes


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="groundguard", description="Detecta y limpia Ground.exe (Grenam)")
    ap.add_argument("paths", nargs="+", help="carpetas o unidades a escanear (ej: C:\\ E:\\)")
    ap.add_argument("--clean", action="store_true", help="limpiar (por defecto solo reporta)")
    ap.add_argument("--orphans", action="store_true",
                    help="con --clean, tambien recupera originales ocultos sin copia falsa (confianza baja)")
    args = ap.parse_args(argv)

    stats: dict = {}
    findings = scan(args.paths, known_hashes(), stats=stats)
    print(f"{stats['dirs']} carpetas revisadas, {stats['skipped']} sin acceso.")
    if not findings:
        print("Sin infecciones encontradas.")
    for f in findings:
        print(f"[{f.confidence}] {f.kind}: {f.fake_path}  <-  {f.original_path or '-'}  ({f.size} bytes)")
    startup = find_startup_entries(known_hashes())
    for e in startup:
        print(f"[inicio] {e.describe()}")

    if args.clean:
        for f in findings:
            if f.confidence == "baja" and not args.orphans:
                print(f"Omitido (confianza baja, usa --orphans): {f.original_path}")
                continue
            print(clean_finding(f).message)
        for line in clean_system():
            print(line)
    elif findings or startup:
        print("\nUsa --clean para limpiar (el archivo infectado va a cuarentena).")
    return 1 if (findings or startup) and not args.clean else 0


if __name__ == "__main__":
    sys.exit(main())
