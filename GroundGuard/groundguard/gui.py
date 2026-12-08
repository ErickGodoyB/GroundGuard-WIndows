"""Interfaz PyQt6: ventana principal, icono en la bandeja y proteccion USB."""
from __future__ import annotations

import os
import sys
import threading
import time
from typing import List, Tuple

from PyQt6.QtCore import QSettings, Qt, QThread, QTimer, pyqtSignal
from PyQt6.QtGui import QAction, QColor
from PyQt6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QFileDialog, QFrame, QHBoxLayout, QHeaderView,
    QLabel, QMainWindow, QMenu, QMessageBox, QPlainTextEdit, QProgressBar, QPushButton,
    QStackedWidget, QSystemTrayIcon, QTableWidget, QTableWidgetItem, QTabWidget, QVBoxLayout,
    QWidget,
)

from . import __version__
from . import theme
from .cleaner import (clean_finding, default_quarantine_dir, delete_quarantine, empty_quarantine,
                      list_quarantine, restore_quarantine)
from .scanner import CONF_LOW, KIND_ORPHAN, Finding, scan
from .system_clean import (StartupEntry, clean_system, find_startup_entries, ground_running,
                           is_autostart, known_hashes, set_autostart, stop_ground_processes)
from .usb_monitor import DRIVE_REMOVABLE, DriveWatcher, list_drives

EMPTY_FIRST = "Todavía no hay resultados.\nPulsa «Escanear PC» o elige una carpeta o unidad."
EMPTY_CLEAN = "Sin amenazas en el último análisis."


def _card() -> QFrame:
    f = QFrame()
    f.setObjectName("card")
    return f


def _label(text: str = "", name: str = "") -> QLabel:
    lb = QLabel(text)
    if name:
        lb.setObjectName(name)
    return lb


def _divider() -> QFrame:
    line = QFrame()
    line.setObjectName("divider")
    line.setFixedHeight(1)
    return line


def _style_table(t: QTableWidget) -> None:
    t.verticalHeader().setVisible(False)
    t.verticalHeader().setDefaultSectionSize(34)
    t.setShowGrid(False)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setWordWrap(False)
    t.setTextElideMode(Qt.TextElideMode.ElideMiddle)   # las rutas largas se recortan por el medio
    t.horizontalHeader().setHighlightSections(False)
    t.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)


class ScanWorker(QThread):
    progress = pyqtSignal(str)
    done = pyqtSignal(list)

    def __init__(self, paths: List[str], hashes: List[str]):
        super().__init__()
        self.paths, self.hashes = paths, hashes
        self._cancel = threading.Event()
        self.stats: dict = {}

    def cancel(self) -> None:
        self._cancel.set()

    def run(self) -> None:
        res = scan(self.paths, self.hashes, on_progress=self.progress.emit, cancel=self._cancel,
                   stats=self.stats)
        self.done.emit(res)


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"GroundGuard {__version__}")
        self.setWindowIcon(theme.app_icon())
        self.resize(1000, 720)
        self.setMinimumSize(820, 600)
        self.settings = QSettings("GroundGuard", "GroundGuard")
        self.watcher = DriveWatcher()
        self.worker: ScanWorker | None = None
        self.queue: List[Tuple[List[str], str, bool]] = []
        self.current: Tuple[str, bool] = ("", False)
        self.findings: List[Finding] = []
        self._qentries: list = []
        self._verify_pass = 0
        self._quitting = False
        self._last_scan = ""
        self._startup: List[StartupEntry] = []

        self._build_ui()
        self._build_tray()
        self._check_startup()
        self._apply_status()
        self._update_results_view()
        self._refresh_quarantine()

        self.timer = QTimer(self)
        self.timer.timeout.connect(self._poll_usb)
        self.timer.start(2000)
        QTimer.singleShot(1500, self._startup_scan)

    def _startup_scan(self) -> None:
        """--scan (primer uso tras instalar): escanea toda la PC y USB conectados.
        Al iniciar con Windows: escanea los USB que ya estaban conectados."""
        drives = list_drives()
        if "--scan" in sys.argv:
            self._reset_results()
            self.start_scan(list(drives) or [os.path.expanduser("~")], "PC completa", auto=False)
        elif self.chk_usb.isChecked():
            for root, kind in drives.items():
                if kind == DRIVE_REMOVABLE:
                    self.start_scan([root], f"USB {root}", auto=self.chk_auto.isChecked())

    # ================================================================ UI
    def _build_ui(self) -> None:
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.addTab(self._build_scan_tab(), "Análisis")
        self.tabs.addTab(self._build_quarantine_tab(), "Cuarentena")
        self.tabs.currentChanged.connect(lambda i: self._refresh_quarantine() if i == 1 else None)

        outer = QWidget()
        lay = QVBoxLayout(outer)
        lay.setContentsMargins(20, 10, 20, 16)
        lay.addWidget(self.tabs)
        self.setCentralWidget(outer)

    def _build_scan_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 14, 0, 0)
        lay.setSpacing(12)

        # --- Estado + accion principal + opciones de proteccion ---
        self.status_card = _card()
        sc = QVBoxLayout(self.status_card)
        sc.setContentsMargins(20, 18, 20, 14)
        sc.setSpacing(14)

        top = QHBoxLayout()
        top.setSpacing(16)
        self.status_icon = QLabel()
        self.status_icon.setFixedSize(56, 56)
        texts = QVBoxLayout()
        texts.setSpacing(3)
        self.status = _label("", "statusTitle")
        self.status_sub = _label("", "statusSub")
        self.status_sub.setWordWrap(True)
        self.last_scan_lbl = _label("", "muted")
        texts.addWidget(self.status)
        texts.addWidget(self.status_sub)
        texts.addWidget(self.last_scan_lbl)
        top.addWidget(self.status_icon, 0, Qt.AlignmentFlag.AlignTop)
        top.addLayout(texts, 1)
        self.btn_pc = QPushButton("Escanear PC")
        self.btn_pc.setObjectName("primary")
        self.btn_pc.setToolTip("Revisa todos los discos y las unidades USB conectadas")
        top.addWidget(self.btn_pc, 0, Qt.AlignmentFlag.AlignVCenter)
        sc.addLayout(top)
        sc.addWidget(_divider())

        opts = QHBoxLayout()
        opts.setSpacing(26)
        self.chk_usb = QCheckBox("Escanear USB al conectarlos")
        self.chk_auto = QCheckBox("Limpiar automáticamente")
        self.chk_auto.setToolTip("Solo limpia los hallazgos de confianza alta o media.\n"
                                 "Los originales huérfanos siempre quedan para revisar.")
        self.chk_boot = QCheckBox("Iniciar con Windows")
        self.chk_usb.setChecked(self.settings.value("usb", True, bool))
        self.chk_auto.setChecked(self.settings.value("auto", False, bool))
        self.chk_boot.setChecked(is_autostart())
        for c in (self.chk_usb, self.chk_auto, self.chk_boot):
            opts.addWidget(c)
        opts.addStretch()
        sc.addLayout(opts)
        lay.addWidget(self.status_card)

        # --- Acciones secundarias + progreso ---
        row = QHBoxLayout()
        row.setSpacing(8)
        self.btn_dir = QPushButton("Escanear carpeta o unidad…")
        self.btn_sys = QPushButton("Limpiar sistema")
        self.btn_sys.setToolTip("Detiene Ground.exe, lo pone en cuarentena y quita su marca del registro y su arranque con Windows (registro y carpeta Inicio)")
        row.addWidget(self.btn_dir)
        row.addWidget(self.btn_sys)
        row.addStretch()
        self.progress_lbl = _label("", "muted")
        self.busy = QProgressBar()
        self.busy.setRange(0, 0)
        self.busy.setFixedWidth(140)
        self.busy.setTextVisible(False)
        self.btn_cancel = QPushButton("Cancelar")
        row.addWidget(self.progress_lbl)
        row.addWidget(self.busy, 0, Qt.AlignmentFlag.AlignVCenter)
        row.addWidget(self.btn_cancel)
        lay.addLayout(row)
        self._set_busy(False)

        # --- Resultados ---
        res = _card()
        rl = QVBoxLayout(res)
        rl.setContentsMargins(16, 14, 16, 14)
        rl.setSpacing(10)
        head = QHBoxLayout()
        head.addWidget(_label("Resultados", "sectionTitle"))
        self.count_lbl = _label("", "muted")
        head.addWidget(self.count_lbl)
        head.addStretch()
        self.chk_all = QCheckBox("Seleccionar todos")
        head.addWidget(self.chk_all)
        rl.addLayout(head)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Archivo infectado", "Original oculto", "Tamaño", "Confianza"])
        _style_table(self.table)
        hh = self.table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(2, 100)
        self.table.setColumnWidth(3, 100)
        self.empty_lbl = _label(EMPTY_FIRST, "empty")
        self.empty_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.results_stack = QStackedWidget()
        self.results_stack.addWidget(self.empty_lbl)
        self.results_stack.addWidget(self.table)
        rl.addWidget(self.results_stack, 1)

        foot = QHBoxLayout()
        self.sel_lbl = _label("", "muted")
        foot.addWidget(self.sel_lbl)
        foot.addStretch()
        self.btn_clean = QPushButton("Limpiar seleccionados")
        self.btn_clean.setObjectName("danger")
        foot.addWidget(self.btn_clean)
        rl.addLayout(foot)
        lay.addWidget(res, 3)

        # --- Registro ---
        lay.addWidget(_label("Registro", "sectionTitle"))
        self.log = QPlainTextEdit()
        self.log.setObjectName("log")
        self.log.setReadOnly(True)
        self.log.setMinimumHeight(90)
        self.log.setMaximumHeight(170)
        lay.addWidget(self.log, 1)

        self.chk_all.toggled.connect(self._select_all)
        self.table.itemChanged.connect(lambda _i: self._sync_all())
        self.btn_pc.clicked.connect(self._scan_pc)
        self.btn_dir.clicked.connect(self._scan_dir)
        self.btn_sys.clicked.connect(self._clean_system)
        self.btn_cancel.clicked.connect(self._cancel)
        self.btn_clean.clicked.connect(self._clean_selected)
        self.chk_usb.toggled.connect(self._on_opts)
        self.chk_auto.toggled.connect(self._on_opts)
        self.chk_boot.toggled.connect(self._on_boot)
        return page

    # ---------- cuarentena ----------
    def _build_quarantine_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 14, 0, 0)
        card = _card()
        cl = QVBoxLayout(card)
        cl.setContentsMargins(16, 14, 16, 14)
        cl.setSpacing(10)

        head = QHBoxLayout()
        head.addWidget(_label("Archivos en cuarentena", "sectionTitle"))
        head.addStretch()
        b_ref = QPushButton("Actualizar")
        head.addWidget(b_ref)
        cl.addLayout(head)
        where = _label(f"Guardados en {default_quarantine_dir()}. Restaurar un archivo lo devuelve a su ruta "
                       "original; eliminarlo no se puede deshacer.", "muted")
        where.setWordWrap(True)
        cl.addWidget(where)

        self.qtable = QTableWidget(0, 3)
        self.qtable.setHorizontalHeaderLabels(["Fecha", "Ruta original", "SHA-256"])
        _style_table(self.qtable)
        qh = self.qtable.horizontalHeader()
        qh.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        qh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        qh.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        self.qtable.setColumnWidth(0, 140)
        self.qtable.setColumnWidth(2, 160)
        self.qempty = _label("La cuarentena está vacía.", "empty")
        self.qempty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.qstack = QStackedWidget()
        self.qstack.addWidget(self.qempty)
        self.qstack.addWidget(self.qtable)
        cl.addWidget(self.qstack, 1)

        row = QHBoxLayout()
        row.addStretch()
        self.b_res = QPushButton("Restaurar…")
        self.b_del = QPushButton("Eliminar")
        self.b_del.setObjectName("dangerOutline")
        self.b_all = QPushButton("Vaciar cuarentena")
        self.b_all.setObjectName("danger")
        for b in (self.b_res, self.b_del, self.b_all):
            row.addWidget(b)
        cl.addLayout(row)
        lay.addWidget(card)

        b_ref.clicked.connect(self._refresh_quarantine)
        self.b_res.clicked.connect(self._restore_selected)
        self.b_del.clicked.connect(self._delete_selected)
        self.b_all.clicked.connect(self._empty_quarantine)
        self.qtable.itemSelectionChanged.connect(self._update_quarantine_buttons)
        return page

    def _refresh_quarantine(self) -> None:
        self._qentries = list_quarantine()
        self.qtable.setRowCount(0)
        for e in self._qentries:
            r = self.qtable.rowCount()
            self.qtable.insertRow(r)
            try:
                when = time.strftime("%d/%m/%Y %H:%M", time.strptime(e.time, "%Y%m%d_%H%M%S"))
            except ValueError:
                when = e.time
            self.qtable.setItem(r, 0, QTableWidgetItem(when))
            path_item = QTableWidgetItem(e.original_path)
            path_item.setToolTip(e.original_path)
            self.qtable.setItem(r, 1, path_item)
            h = QTableWidgetItem(e.sha256[:16] if e.sha256 else "—")
            h.setToolTip(e.sha256)
            h.setForeground(QColor(theme.MUTED))
            self.qtable.setItem(r, 2, h)
        n = len(self._qentries)
        self.qstack.setCurrentIndex(1 if n else 0)
        self.tabs.setTabText(1, f"Cuarentena ({n})" if n else "Cuarentena")
        self.b_all.setEnabled(n > 0)
        self._update_quarantine_buttons()

    def _update_quarantine_buttons(self) -> None:
        has = self._selected_entry() is not None and bool(self.qtable.selectedItems())
        self.b_res.setEnabled(has)
        self.b_del.setEnabled(has)

    def _selected_entry(self):
        r = self.qtable.currentRow()
        if r < 0 or r >= len(self._qentries):
            return None
        return self._qentries[r]

    def _restore_selected(self) -> None:
        e = self._selected_entry()
        if not e:
            return
        ok = QMessageBox.warning(
            self, "Restaurar de cuarentena",
            "Este archivo fue detectado como infectado. Restaurarlo puede volver a infectar el equipo.\n\n"
            f"¿Restaurar en {e.original_path}?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        if ok == QMessageBox.StandardButton.Yes:
            self._log(restore_quarantine(e).message)
            self._refresh_quarantine()

    def _delete_selected(self) -> None:
        e = self._selected_entry()
        if not e:
            return
        ok = QMessageBox.question(self, "Eliminar", "¿Eliminar definitivamente? No se puede deshacer.",
                                  QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                  QMessageBox.StandardButton.No)
        if ok == QMessageBox.StandardButton.Yes:
            self._log(delete_quarantine(e).message)
            self._refresh_quarantine()

    def _empty_quarantine(self) -> None:
        if not list_quarantine():
            self._log("La cuarentena ya está vacía.")
            return
        ok = QMessageBox.question(self, "Vaciar cuarentena",
                                  "¿Eliminar definitivamente TODO lo que hay en cuarentena? No se puede deshacer.",
                                  QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                  QMessageBox.StandardButton.No)
        if ok == QMessageBox.StandardButton.Yes:
            self._log(f"Cuarentena vaciada: {empty_quarantine()} archivo(s) eliminados.")
            self._refresh_quarantine()

    def _build_tray(self) -> None:
        self.tray = QSystemTrayIcon(theme.app_icon(), self)
        menu = QMenu()
        act_open = QAction("Abrir GroundGuard", self)
        act_open.triggered.connect(self._show)
        act_quit = QAction("Salir", self)
        act_quit.triggered.connect(self._quit)
        menu.addAction(act_open)
        menu.addSeparator()
        menu.addAction(act_quit)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(
            lambda r: self._show() if r == QSystemTrayIcon.ActivationReason.Trigger else None)
        self.tray.show()

    # ================================================================ estado
    def _apply_status(self) -> None:
        if ground_running():
            state = "alert"
            title = "Ground.exe se está ejecutando"
            sub = "Pulsa «Limpiar sistema» para detenerlo y ponerlo en cuarentena."
        elif self._startup:
            state = "alert"
            n = len(self._startup)
            title = "Ground.exe arranca con Windows"
            sub = (f"{n} entrada{'s' if n != 1 else ''} de inicio lo ejecuta{'n' if n != 1 else ''} "
                   "(detalle en el Registro). Pulsa «Limpiar sistema» para quitarla"
                   f"{'s' if n != 1 else ''}.")
        elif self.findings:
            state = "alert"
            n = len(self.findings)
            title = "Infección detectada"
            sub = f"{n} archivo{'s' if n != 1 else ''} pendiente{'s' if n != 1 else ''} de revisar en Resultados."
        elif self.chk_usb.isChecked():
            state = "ok"
            title = "Protección USB activa"
            sub = "Cada unidad que conectes se escanea al momento."
            if self.chk_auto.isChecked():
                sub += " Lo que se detecte con confianza alta o media se limpia solo."
        else:
            state = "off"
            title = "Protección USB desactivada"
            sub = "Las unidades nuevas no se revisan al conectarlas."

        color, soft, mark = theme.STATES[state]
        self.status.setText(title)
        self.status.setStyleSheet(f"color:{color};")
        self.status_sub.setText(sub)
        self.status_icon.setPixmap(theme.shield_pixmap(color, 56, mark))
        self.last_scan_lbl.setText(self._last_scan or "Aún no se ha hecho ningún análisis en esta sesión.")
        self.status_card.setStyleSheet(
            f"QFrame#card {{ background:{soft}; border:1px solid {soft}; border-left:4px solid {color};"
            f" border-radius:10px; }}")
        self.tray.setIcon(theme.make_icon(color, mark))
        self.tray.setToolTip(f"GroundGuard: {title}")

    def _on_opts(self) -> None:
        self.settings.setValue("usb", self.chk_usb.isChecked())
        self.settings.setValue("auto", self.chk_auto.isChecked())
        self._apply_status()

    def _on_boot(self, on: bool) -> None:
        if getattr(sys, "frozen", False):
            cmd = f'"{sys.executable}" --minimized'
        else:
            cmd = f'"{sys.executable}" "{os.path.abspath(sys.argv[0])}" --minimized'
        try:
            set_autostart(on, cmd)
        except OSError as e:
            self._log(f"No se pudo cambiar el inicio con Windows: {e}")
        # La casilla muestra lo que de verdad quedó en el registro
        self.chk_boot.blockSignals(True)
        self.chk_boot.setChecked(is_autostart())
        self.chk_boot.blockSignals(False)

    def _check_startup(self) -> None:
        """Busca entradas de inicio que lanzan Ground.exe. Solo avisa de las nuevas."""
        try:
            found = find_startup_entries(known_hashes())
        except OSError as e:
            self._log(f"No se pudieron revisar los programas de inicio: {e}")
            return
        old = {x.describe() for x in self._startup}
        new = [e for e in found if e.describe() not in old]
        self._startup = found
        for e in new:
            self._log(f"Inicio automático de Ground.exe: {e.describe()}")
        if new:
            self.tray.showMessage("GroundGuard", "Ground.exe está configurado para arrancar con Windows.",
                                  QSystemTrayIcon.MessageIcon.Warning, 8000)

    def _log(self, msg: str) -> None:
        self.log.appendPlainText(f"{time.strftime('%H:%M:%S')}  {msg}")

    def _set_busy(self, on: bool) -> None:
        self.busy.setVisible(on)
        self.btn_cancel.setVisible(on)
        self.progress_lbl.setVisible(on)
        if not on:
            self.progress_lbl.clear()

    def _on_progress(self, folder: str) -> None:
        fm = self.progress_lbl.fontMetrics()
        self.progress_lbl.setText(fm.elidedText(folder, Qt.TextElideMode.ElideMiddle, 340))
        self.progress_lbl.setToolTip(folder)

    # ================================================================ escaneo
    def _reset_results(self) -> None:
        self._verify_pass = 0
        self.table.setRowCount(0)
        self.findings.clear()
        self._update_results_view()

    def _scan_pc(self) -> None:
        drives = list(list_drives()) or [os.path.expanduser("~")]
        self._reset_results()
        self.start_scan(drives, "PC completa", auto=False)

    def _scan_dir(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Elegir carpeta o unidad")
        if d:
            self._reset_results()
            self.start_scan([d], d, auto=False)

    def start_scan(self, paths: List[str], label: str, auto: bool) -> None:
        if self.worker and self.worker.isRunning():
            self.queue.append((paths, label, auto))
            self._log(f"En cola: {label}")
            return
        self.current = (label, auto)
        self._log(f"Escaneando {label}…")
        self._set_busy(True)
        self.progress_lbl.setText(f"Escaneando {label}…")
        self.worker = ScanWorker(paths, known_hashes())
        self.worker.progress.connect(self._on_progress)
        self.worker.done.connect(self._on_done)
        self.worker.start()

    def _cancel(self) -> None:
        if self.worker:
            self.worker.cancel()
        self.queue.clear()

    def _on_done(self, found: List[Finding]) -> None:
        label, auto = self.current
        st = self.worker.stats if self.worker else {}
        extra = f" ({st.get('dirs', 0)} carpetas, {st.get('skipped', 0)} sin acceso)" if st else ""
        self._log(f"{label}: {len(found)} infección(es).{extra}")
        result = "sin amenazas" if not found else f"{len(found)} hallazgo{'s' if len(found) != 1 else ''}"
        self._last_scan = f"Último análisis: {label}, {time.strftime('%H:%M')}. Resultado: {result}."
        cleaned_dirs: set = set()

        if found:
            if auto:
                # Los "huerfanos" (confianza baja) nunca se tocan solos: quedan para revisar.
                sure = [f for f in found if f.confidence != CONF_LOW]
                cleaned = 0
                for f in sure:
                    res = clean_finding(f)
                    self._log(res.message)
                    if res.ok:
                        cleaned += 1
                        cleaned_dirs.add(os.path.dirname(f.fake_path))
                for f in found:
                    if f.confidence == CONF_LOW:
                        self._add_row(f)
                if sure:
                    self.tray.showMessage("GroundGuard", f"{label}: limpiados {cleaned} de {len(sure)} archivos.",
                                          QSystemTrayIcon.MessageIcon.Information, 6000)
            else:
                for f in found:
                    self._add_row(f)
                self.tray.showMessage("GroundGuard", f"{len(found)} archivo(s) infectado(s) en {label}.",
                                      QSystemTrayIcon.MessageIcon.Warning, 8000)
                self._show()
        self._check_startup()
        if self._startup:
            self._last_scan = self._last_scan[:-1] + f", {len(self._startup)} en el inicio de Windows."
        self._update_results_view()
        self._apply_status()

        # Verificacion: tras limpiar se vuelve a revisar esas carpetas (hasta 2 pasadas)
        if label == "verificación":
            if cleaned_dirs and self._verify_pass < 2:
                self._verify_pass += 1
                self.queue.insert(0, (sorted(cleaned_dirs), "verificación", True))
            elif not found:
                self._log("Verificación: sin amenazas pendientes.")
                self._verify_pass = 0
        elif cleaned_dirs:
            # Limpieza automática (USB o arranque): revisar de nuevo esas carpetas
            self._verify_pass = 1
            self.queue.insert(0, (sorted(cleaned_dirs), "verificación", True))

        if self.queue:
            paths, lbl, a = self.queue.pop(0)
            self.start_scan(paths, lbl, a)
        else:
            self._set_busy(False)

    def _add_row(self, f: Finding) -> None:
        self.findings.append(f)
        self.table.blockSignals(True)
        r = self.table.rowCount()
        self.table.insertRow(r)
        orphan = f.kind == KIND_ORPHAN
        first = f.original_path if orphan else f.fake_path
        it = QTableWidgetItem(first)
        it.setToolTip(first)
        it.setFlags(it.flags() | Qt.ItemFlag.ItemIsUserCheckable)
        # Los huerfanos vienen SIN marcar: el usuario decide si recuperarlos.
        it.setCheckState(Qt.CheckState.Unchecked if f.confidence == CONF_LOW else Qt.CheckState.Checked)
        it.setData(Qt.ItemDataRole.UserRole, f)
        self.table.setItem(r, 0, it)

        second = f"Recuperar como {f.fake_path}" if orphan else (f.original_path or "—")
        it2 = QTableWidgetItem(second)
        it2.setToolTip(second)
        it2.setForeground(QColor(theme.MUTED))
        self.table.setItem(r, 1, it2)

        size = QTableWidgetItem(f"{f.size / 1024:,.0f} KB".replace(",", "."))
        size.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        size.setToolTip(f"{f.size:,} bytes".replace(",", "."))
        self.table.setItem(r, 2, size)

        fg, _bg = theme.CONF_COLORS.get(f.confidence, (theme.MUTED, theme.IDLE_SOFT))
        conf = QTableWidgetItem(f.confidence.capitalize())
        conf.setForeground(QColor(fg))
        conf.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        font = conf.font()
        font.setBold(True)
        conf.setFont(font)
        self.table.setItem(r, 3, conf)
        self.table.blockSignals(False)
        self._sync_all()

    def _update_results_view(self) -> None:
        n = self.table.rowCount()
        self.results_stack.setCurrentIndex(1 if n else 0)
        self.empty_lbl.setText(EMPTY_CLEAN if self._last_scan else EMPTY_FIRST)
        self.count_lbl.setText(f"· {n}" if n else "")
        self.chk_all.setVisible(n > 0)
        self.btn_clean.setVisible(n > 0)
        checked = sum(1 for r in range(n)
                      if self.table.item(r, 0) and self.table.item(r, 0).checkState() == Qt.CheckState.Checked)
        self.btn_clean.setEnabled(checked > 0)
        self.sel_lbl.setText(f"{checked} de {n} seleccionados" if n else "")

    # ================================================================ limpieza
    def _select_all(self, on: bool) -> None:
        state = Qt.CheckState.Checked if on else Qt.CheckState.Unchecked
        self.table.blockSignals(True)
        for r in range(self.table.rowCount()):
            it = self.table.item(r, 0)
            if it is not None:
                it.setCheckState(state)
        self.table.blockSignals(False)
        self._update_results_view()

    def _sync_all(self) -> None:
        """Deja la casilla 'Seleccionar todos' acorde a las filas."""
        n = self.table.rowCount()
        items = [self.table.item(r, 0) for r in range(n)]
        all_on = n > 0 and all(i is not None and i.checkState() == Qt.CheckState.Checked for i in items)
        self.chk_all.blockSignals(True)
        self.chk_all.setChecked(all_on)
        self.chk_all.blockSignals(False)
        self._update_results_view()

    def _clean_selected(self) -> None:
        killed = stop_ground_processes()      # si sigue activo, reinfecta mientras limpias
        if killed:
            self._log(f"Procesos Ground.exe terminados: {killed}")
        cleaned_dirs: set = set()
        for r in reversed(range(self.table.rowCount())):
            it = self.table.item(r, 0)
            if it.checkState() != Qt.CheckState.Checked:
                continue
            f: Finding = it.data(Qt.ItemDataRole.UserRole)
            res = clean_finding(f)
            self._log(res.message)
            if res.ok:
                cleaned_dirs.add(os.path.dirname(f.fake_path))
                self.table.removeRow(r)
                if f in self.findings:
                    self.findings.remove(f)
        self._sync_all()
        self._apply_status()
        self._refresh_quarantine()
        if cleaned_dirs:
            self._verify_pass = 1
            self.start_scan(sorted(cleaned_dirs), "verificación", auto=True)

    def _clean_system(self) -> None:
        for line in clean_system():
            self._log(line)
        self._check_startup()
        for e in self._startup:
            self._log(f"Sigue en el inicio: {e.describe()}")
        self._apply_status()
        self._refresh_quarantine()

    # ================================================================ USB
    def _poll_usb(self) -> None:
        new = self.watcher.poll()
        if not new or not self.chk_usb.isChecked():
            return
        for root in new:
            self._log(f"Unidad conectada: {root}")
            self.tray.showMessage("GroundGuard", f"Escaneando unidad {root}…",
                                  QSystemTrayIcon.MessageIcon.Information, 3000)
            self.start_scan([root], f"USB {root}", auto=self.chk_auto.isChecked())

    # ================================================================ ventana / bandeja
    def _show(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _quit(self) -> None:
        self._quitting = True
        self._cancel()
        QApplication.quit()

    def closeEvent(self, e) -> None:  # noqa: N802
        if self._quitting or not QSystemTrayIcon.isSystemTrayAvailable():
            e.accept()
            return
        e.ignore()
        self.hide()
        self.tray.showMessage("GroundGuard", "Sigue abierto en la bandeja. Para cerrarlo: clic derecho en el icono → Salir.",
                              QSystemTrayIcon.MessageIcon.Information, 3000)
