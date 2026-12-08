import sys

from PyQt6.QtCore import QDir, QLockFile
from PyQt6.QtWidgets import QApplication

from groundguard.gui import MainWindow
from groundguard.theme import apply_theme


def main() -> int:
    app = QApplication(sys.argv)
    apply_theme(app)
    app.setQuitOnLastWindowClosed(False)   # sigue en la bandeja al cerrar la ventana

    # Una sola instancia (evita duplicados entre inicio con Windows y acceso directo)
    lock = QLockFile(QDir.temp().filePath("groundguard.lock"))
    lock.setStaleLockTime(0)
    if not lock.tryLock(100):
        return 0

    win = MainWindow()
    if "--minimized" not in sys.argv:
        win.show()
    code = app.exec()
    lock.unlock()
    return code


if __name__ == "__main__":
    sys.exit(main())
