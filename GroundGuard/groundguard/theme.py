"""Tema visual de GroundGuard: paleta, hoja de estilos (QSS) e icono del escudo."""
from __future__ import annotations

import os
import tempfile

from PyQt6.QtCore import QPointF, Qt
from PyQt6.QtGui import QColor, QFont, QIcon, QImage, QPainter, QPainterPath, QPen, QPixmap

# --- Paleta -----------------------------------------------------------------
BG = "#f3f5f7"
SURFACE = "#ffffff"
BORDER = "#d9dee5"
TEXT = "#1c2530"
MUTED = "#5b6776"

ACCENT = "#1e6b57"        # verde del escudo: protegido / accion principal
ACCENT_HOVER = "#185946"
ACCENT_SOFT = "#e4f1ec"
DANGER = "#b8322a"        # infeccion / acciones que borran o modifican
DANGER_HOVER = "#9c2a23"
DANGER_SOFT = "#fbe9e7"
WARN = "#9a620f"
WARN_SOFT = "#fdf3e1"
IDLE = "#6b7480"
IDLE_SOFT = "#eceff2"

# estado -> (color fuerte, fondo suave, marca del escudo)
STATES = {
    "ok": (ACCENT, ACCENT_SOFT, "check"),
    "alert": (DANGER, DANGER_SOFT, "alert"),
    "off": (IDLE, IDLE_SOFT, None),
}

# confianza del hallazgo -> (texto, fondo)
CONF_COLORS = {
    "alta": (DANGER, DANGER_SOFT),
    "media": (WARN, WARN_SOFT),
    "baja": (IDLE, IDLE_SOFT),
}


# --- Escudo ------------------------------------------------------------------
def shield_image(color: str, size: int = 64, mark: str | None = "check") -> QImage:
    """Escudo dibujado en una cuadricula de 64x64 y escalado a `size`.
    mark: 'check' (protegido), 'alert' (infeccion) o None."""
    img = QImage(size, size, QImage.Format.Format_ARGB32_Premultiplied)
    img.fill(Qt.GlobalColor.transparent)
    p = QPainter(img)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.scale(size / 64, size / 64)

    path = QPainterPath()
    path.moveTo(32, 3)
    path.lineTo(57, 12)
    path.lineTo(55, 34)
    path.quadTo(50, 51, 32, 61)
    path.quadTo(14, 51, 9, 34)
    path.lineTo(7, 12)
    path.closeSubpath()
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(color))
    p.drawPath(path)

    pen = QPen(QColor("white"), 6.5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    if mark == "check":
        p.drawPolyline([QPointF(20, 32), QPointF(28.5, 40.5), QPointF(44, 23)])
    elif mark == "alert":
        p.drawLine(QPointF(32, 17), QPointF(32, 35))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("white"))
        p.drawEllipse(QPointF(32, 45), 3.8, 3.8)
    p.end()
    return img


def shield_pixmap(color: str, size: int = 64, mark: str | None = "check") -> QPixmap:
    return QPixmap.fromImage(shield_image(color, size, mark))


def make_icon(color: str = ACCENT, mark: str | None = "check") -> QIcon:
    icon = QIcon()
    for s in (16, 20, 24, 32, 48, 64, 128, 256):
        icon.addPixmap(shield_pixmap(color, s, mark))
    return icon


def app_icon() -> QIcon:
    return make_icon(ACCENT, "check")


# --- Hoja de estilos -----------------------------------------------------------
def _check_png() -> str:
    """Marca blanca para las casillas marcadas (QSS solo acepta imagenes desde archivo)."""
    path = os.path.join(tempfile.gettempdir(), "groundguard_check.png")
    img = QImage(32, 32, QImage.Format.Format_ARGB32_Premultiplied)
    img.fill(Qt.GlobalColor.transparent)
    p = QPainter(img)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setPen(QPen(QColor("white"), 4.2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    p.drawPolyline([QPointF(8, 16.5), QPointF(13.5, 22), QPointF(24, 10)])
    p.end()
    img.save(path, "PNG")
    return path.replace("\\", "/")


def stylesheet() -> str:
    check = _check_png()
    return f"""
QMainWindow {{ background: {BG}; }}
QWidget {{ color: {TEXT}; }}
QToolTip {{ background: {TEXT}; color: white; border: none; padding: 4px 6px; }}

QTabWidget::pane {{ border: none; background: transparent; }}
QTabBar {{ qproperty-drawBase: 0; }}
QTabBar::tab {{
    background: transparent; color: {MUTED};
    padding: 8px 4px; margin-right: 22px;
    border: none; border-bottom: 2px solid transparent;
}}
QTabBar::tab:hover {{ color: {TEXT}; }}
QTabBar::tab:selected {{ color: {TEXT}; border-bottom: 2px solid {ACCENT}; font-weight: 600; }}

QFrame#card {{ background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 10px; }}
QFrame#divider {{ background: {BORDER}; border: none; }}
QLabel#statusTitle {{ font-size: 15pt; font-weight: 600; }}
QLabel#statusSub {{ color: {TEXT}; }}
QLabel#muted {{ color: {MUTED}; }}
QLabel#sectionTitle {{ font-size: 10.5pt; font-weight: 600; }}
QLabel#empty {{ color: {MUTED}; padding: 24px; }}

QPushButton {{
    background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 6px;
    padding: 7px 14px; min-height: 18px;
}}
QPushButton:hover {{ background: #eef1f4; border-color: #c6cdd6; }}
QPushButton:pressed {{ background: #e3e7ec; }}
QPushButton:disabled {{ color: #a3abb5; background: #f7f8fa; border-color: #e3e7ec; }}
QPushButton#primary {{ background: {ACCENT}; border-color: {ACCENT}; color: white; font-weight: 600; padding: 9px 20px; }}
QPushButton#primary:hover {{ background: {ACCENT_HOVER}; border-color: {ACCENT_HOVER}; }}
QPushButton#danger {{ background: {DANGER}; border-color: {DANGER}; color: white; font-weight: 600; }}
QPushButton#danger:hover {{ background: {DANGER_HOVER}; border-color: {DANGER_HOVER}; }}
QPushButton#danger:disabled {{ background: #ecc4c0; border-color: #ecc4c0; color: white; }}
QPushButton#dangerOutline {{ color: {DANGER}; }}
QPushButton#dangerOutline:hover {{ background: {DANGER_SOFT}; border-color: #e5b3ae; }}
QPushButton#dangerOutline:disabled {{ color: #a3abb5; }}

QCheckBox {{ spacing: 8px; }}
QCheckBox::indicator, QTableView::indicator {{
    width: 16px; height: 16px; border: 1px solid #aab4bf; border-radius: 4px; background: white;
}}
QCheckBox::indicator:hover, QTableView::indicator:hover {{ border-color: {ACCENT}; }}
QCheckBox::indicator:checked, QTableView::indicator:checked {{
    background: {ACCENT}; border-color: {ACCENT}; image: url({check});
}}
QCheckBox:disabled {{ color: #a3abb5; }}
QCheckBox::indicator:disabled {{ background: #f1f3f5; border-color: #d5dbe1; }}

QTableWidget {{
    background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 8px;
    gridline-color: transparent; outline: 0;
    selection-background-color: {ACCENT_SOFT}; selection-color: {TEXT};
}}
QTableWidget::item {{ padding: 0 8px; border-bottom: 1px solid #eef1f4; }}
QHeaderView::section {{
    background: #f7f8fa; color: {MUTED}; font-weight: 600;
    border: none; border-bottom: 1px solid {BORDER}; padding: 7px 8px;
}}
QTableCornerButton::section {{ background: #f7f8fa; border: none; }}

QPlainTextEdit#log {{
    background: #fbfcfd; border: 1px solid {BORDER}; border-radius: 8px;
    font-family: Consolas, "Cascadia Mono", monospace; font-size: 9pt; color: #3a4550; padding: 6px;
}}

QProgressBar {{ border: none; background: {IDLE_SOFT}; border-radius: 2px; max-height: 4px; min-height: 4px; }}
QProgressBar::chunk {{ background: {ACCENT}; border-radius: 2px; }}

QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: #c9d0d8; border-radius: 3px; min-height: 30px; }}
QScrollBar::handle:vertical:hover {{ background: #aab4bf; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: #c9d0d8; border-radius: 3px; min-width: 30px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}

QMenu {{ background: {SURFACE}; border: 1px solid {BORDER}; padding: 4px; }}
QMenu::item {{ padding: 6px 18px; border-radius: 4px; }}
QMenu::item:selected {{ background: {ACCENT_SOFT}; color: {TEXT}; }}
"""


def apply_theme(app) -> None:
    app.setStyle("Fusion")   # base neutra: el aspecto lo pone la hoja de estilos
    font = QFont("Segoe UI", 10)
    app.setFont(font)
    app.setStyleSheet(stylesheet())
    app.setWindowIcon(app_icon())
