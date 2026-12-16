"""Application-wide visual style: two themes on Qt Fusion.

The colours follow the application icon: deep blue-slate surfaces and a cyan
accent. Warm colours are kept for findings and problems. Custom-painted widgets
read the palette, so they follow the theme without any shared state.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication

_RESOURCES = Path(__file__).parent / "resources"
ICON_PATH = _RESOURCES / "netforensics.ico"


@dataclass(frozen=True, slots=True)
class Theme:
    window: str
    surface: str
    raised: str
    border: str
    text: str
    muted: str
    accent: str
    on_accent: str
    selection: str


THEMES: dict[str, Theme] = {
    "dark": Theme(
        window="#0f1a24",
        surface="#152432",
        raised="#1d3142",
        border="#2c4456",
        text="#e6eef4",
        muted="#93a8b8",
        accent="#5ec8d8",
        on_accent="#08212a",
        selection="#24485c",
    ),
    "light": Theme(
        window="#f3f6f8",
        surface="#ffffff",
        raised="#e8eef3",
        border="#ccd9e2",
        text="#14222e",
        muted="#4f6578",
        accent="#0b6e80",
        on_accent="#ffffff",
        selection="#cbe8ee",
    ),
}

# The sidebar stays dark in both themes, like the icon.
SIDEBAR_BACKGROUND = "#0a131b"
SIDEBAR_TEXT = "#b9c9d6"
SIDEBAR_MUTED = "#7890a3"
SIDEBAR_SELECTED = "#1b3040"
SIDEBAR_ACCENT = "#5ec8d8"


@dataclass(frozen=True, slots=True)
class Badge:
    fill: str
    text: str | None
    """``None`` means an outlined badge: ``fill`` is the outline, text stays normal."""


_GREEN = Badge("#1e7a4c", "#ffffff")
_BLUE = Badge("#2f6f9f", "#ffffff")
_RED = Badge("#b92a2c", "#ffffff")

SEVERITY_BADGES: dict[str, Badge] = {
    "informational": Badge("#566673", "#ffffff"),
    "low": _BLUE,
    "medium": Badge("#f2b134", "#1c1300"),
    "high": Badge("#f28540", "#1c0c00"),
    "critical": _RED,
}
# How sure a link between two records is. The weakest is only outlined.
LINK_BADGES: dict[str, Badge] = {
    "exact": _GREEN,
    "strong": _BLUE,
    "probabilistic": Badge("#d99a1e", None),
}
INTEGRITY_BADGES: dict[str, Badge] = {
    "match": _GREEN,
    "MISMATCH": _RED,
    "file missing": _RED,
    "error": _RED,
    "not re-verified": Badge("#7d8f9e", None),
}


def build_palette(name: str) -> QPalette:
    """An explicit palette, so the OS colour mode cannot leak into Fusion."""
    theme = THEMES[name]
    colors = {
        QPalette.ColorRole.Window: theme.window,
        QPalette.ColorRole.WindowText: theme.text,
        QPalette.ColorRole.Base: theme.surface,
        QPalette.ColorRole.AlternateBase: theme.window,
        QPalette.ColorRole.Text: theme.text,
        QPalette.ColorRole.PlaceholderText: theme.muted,
        QPalette.ColorRole.Button: theme.raised,
        QPalette.ColorRole.ButtonText: theme.text,
        QPalette.ColorRole.BrightText: "#ffffff",
        QPalette.ColorRole.ToolTipBase: theme.raised,
        QPalette.ColorRole.ToolTipText: theme.text,
        QPalette.ColorRole.Highlight: theme.accent,
        QPalette.ColorRole.HighlightedText: theme.on_accent,
        QPalette.ColorRole.Link: theme.accent,
        QPalette.ColorRole.LinkVisited: theme.accent,
        # Shades Fusion uses for bevels and frames.
        QPalette.ColorRole.Light: theme.raised,
        QPalette.ColorRole.Midlight: theme.raised,
        QPalette.ColorRole.Mid: theme.border,
        QPalette.ColorRole.Dark: theme.border,
        QPalette.ColorRole.Shadow: "#05090d",
    }
    palette = QPalette()
    for role, color in colors.items():
        palette.setColor(QPalette.ColorGroup.All, role, QColor(color))
    disabled = QColor(theme.muted)
    disabled.setAlpha(150)
    for role in (
        QPalette.ColorRole.WindowText,
        QPalette.ColorRole.Text,
        QPalette.ColorRole.ButtonText,
    ):
        palette.setColor(QPalette.ColorGroup.Disabled, role, disabled)
    return palette


def build_stylesheet(name: str) -> str:
    t = THEMES[name]
    check = (_RESOURCES / f"check-{name}.png").as_posix()
    return f"""
QWidget#Sidebar, QListWidget#Navigation {{
    background: {SIDEBAR_BACKGROUND}; border: none; outline: 0;
}}
QLabel#NavHeader {{ color: #ffffff; font-size: 16px; font-weight: 600; }}

QLabel#ViewTitle {{ font-size: 22px; font-weight: 600; color: {t.text}; }}
QLabel#ViewSubtitle {{ color: {t.muted}; }}

QFrame#StatCard {{
    background: {t.surface}; border: 1px solid {t.border}; border-radius: 8px;
}}
QLabel#StatCardTitle {{ color: {t.muted}; }}
QLabel#StatCardValue {{ color: {t.text}; font-size: 26px; font-weight: 600; }}
QLabel#PanelTitle {{ color: {t.text}; font-size: 14px; font-weight: 600; }}
QLabel#StepNumber {{ color: {t.accent}; font-size: 22px; font-weight: 600; }}

QLabel#PlannedBadge {{
    background: {t.raised}; color: {t.muted}; border-radius: 4px; padding: 2px 8px;
}}

QPushButton {{
    background: {t.raised}; border: 1px solid {t.border}; border-radius: 6px;
    padding: 5px 14px;
}}
QPushButton:hover {{ border-color: {t.accent}; }}
QPushButton:focus {{ border: 2px solid {t.accent}; padding: 4px 13px; }}
QPushButton:pressed {{ background: {t.border}; }}
QPushButton:disabled {{ border-color: {t.raised}; background: transparent; }}
QPushButton[primary="true"] {{
    background: {t.accent}; color: {t.on_accent}; border-color: {t.accent};
    font-weight: 600;
}}
QPushButton[primary="true"]:focus {{ border-color: {t.text}; }}
QPushButton[primary="true"]:disabled {{
    background: transparent; color: {t.muted}; border-color: {t.border};
}}

QLineEdit, QPlainTextEdit, QTextEdit {{
    background: {t.surface}; border: 1px solid {t.border}; border-radius: 6px;
    padding: 4px 6px;
}}
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus {{ border-color: {t.accent}; }}
QPlainTextEdit {{ font-family: "Cascadia Mono", "Consolas", monospace; }}

QTableWidget, QListWidget {{
    background: {t.surface}; alternate-background-color: {t.window};
    border: 1px solid {t.border}; border-radius: 8px; gridline-color: transparent;
    selection-background-color: {t.selection}; selection-color: {t.text};
}}
QCheckBox::indicator, QListWidget::indicator {{
    width: 14px; height: 14px; border: 1px solid {t.muted}; border-radius: 3px;
    background: {t.surface};
}}
QCheckBox::indicator:focus {{ border: 2px solid {t.accent}; }}
QCheckBox::indicator:checked, QListWidget::indicator:checked {{
    background: {t.accent}; border-color: {t.accent}; image: url("{check}");
}}
QTableWidget::item {{ padding: 3px 8px; }}
QHeaderView::section {{
    background: {t.raised}; color: {t.muted}; border: none;
    border-bottom: 1px solid {t.border}; padding: 6px 8px; font-weight: 600;
}}

QGroupBox {{
    background: {t.surface}; border: 1px solid {t.border}; border-radius: 8px;
    margin-top: 26px; padding: 8px;
}}
QGroupBox::title {{
    subcontrol-origin: margin; left: 4px; top: 4px; color: {t.text};
}}

QProgressBar {{
    background: {t.raised}; border: none; border-radius: 4px; max-height: 10px;
    color: transparent;
}}
QProgressBar::chunk {{ background: {t.accent}; border-radius: 4px; }}

QStatusBar {{ background: {SIDEBAR_BACKGROUND}; color: {SIDEBAR_MUTED}; }}
QToolTip {{ background: {t.raised}; color: {t.text}; border: 1px solid {t.border}; }}
"""


def apply_theme(app: QApplication, name: str) -> None:
    app.setPalette(build_palette(name))
    app.setStyleSheet(build_stylesheet(name))
