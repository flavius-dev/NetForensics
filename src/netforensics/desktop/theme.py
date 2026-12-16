"""Application-wide visual style (Qt Fusion, a light palette and a restrained stylesheet)."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtGui import QColor, QPalette

ICON_PATH = Path(__file__).parent / "resources" / "netforensics.ico"

_PALETTE_COLORS: dict[QPalette.ColorRole, str] = {
    QPalette.ColorRole.Window: "#f4f6f8",
    QPalette.ColorRole.WindowText: "#1f2933",
    QPalette.ColorRole.Base: "#ffffff",
    QPalette.ColorRole.AlternateBase: "#f0f4f8",
    QPalette.ColorRole.Text: "#1f2933",
    QPalette.ColorRole.PlaceholderText: "#7b8794",
    QPalette.ColorRole.Button: "#e4e7eb",
    QPalette.ColorRole.ButtonText: "#1f2933",
    QPalette.ColorRole.BrightText: "#ffffff",
    QPalette.ColorRole.ToolTipBase: "#ffffff",
    QPalette.ColorRole.ToolTipText: "#1f2933",
    QPalette.ColorRole.Highlight: "#3e7bfa",
    QPalette.ColorRole.HighlightedText: "#ffffff",
    QPalette.ColorRole.Link: "#2563eb",
    QPalette.ColorRole.LinkVisited: "#6d28d9",
    # Shades Fusion uses for bevels and frames.
    QPalette.ColorRole.Light: "#ffffff",
    QPalette.ColorRole.Midlight: "#f0f4f8",
    QPalette.ColorRole.Mid: "#bcccdc",
    QPalette.ColorRole.Dark: "#9fb3c8",
    QPalette.ColorRole.Shadow: "#52606d",
}

_DISABLED_TEXT_ROLES = (
    QPalette.ColorRole.WindowText,
    QPalette.ColorRole.Text,
    QPalette.ColorRole.ButtonText,
)
_DISABLED_TEXT_COLOR = "#9aa5b1"


def light_palette() -> QPalette:
    """An explicit light palette, so the OS dark mode cannot leak into Fusion."""
    palette = QPalette()
    for role, color in _PALETTE_COLORS.items():
        palette.setColor(QPalette.ColorGroup.All, role, QColor(color))
    for role in _DISABLED_TEXT_ROLES:
        palette.setColor(QPalette.ColorGroup.Disabled, role, QColor(_DISABLED_TEXT_COLOR))
    return palette


SEVERITY_COLORS: dict[str, str] = {
    "informational": "#5b7083",
    "low": "#2f7d4f",
    "medium": "#b7791f",
    "high": "#c2410c",
    "critical": "#b91c1c",
}

STYLESHEET = """
QMainWindow { background: #f4f6f8; }

QListWidget#Navigation {
    background: #1f2933;
    color: #cbd2d9;
    border: none;
    font-size: 13px;
    outline: 0;
}
QListWidget#Navigation::item { padding: 8px 14px; border-left: 3px solid transparent; }
QListWidget#Navigation::item:hover { background: #29343f; color: #ffffff; }
QListWidget#Navigation::item:selected {
    background: #323f4b; color: #ffffff; border-left: 3px solid #3e7bfa;
}

QLabel#NavHeader {
    background: #1f2933; color: #ffffff;
    font-size: 15px; font-weight: 600; padding: 14px 14px 10px 14px;
}

QLabel#ViewTitle { font-size: 20px; font-weight: 600; color: #1f2933; }
QLabel#ViewSubtitle { color: #52606d; }

QFrame#StatCard {
    background: #ffffff;
    border: 1px solid #d9e2ec;
    border-radius: 6px;
}
QLabel#StatCardTitle {
    color: #52606d; font-size: 11px; font-weight: 600;
}
QLabel#StatCardValue { color: #1f2933; font-size: 24px; font-weight: 600; }

QLabel#PlannedBadge {
    background: #e4e7eb; color: #3e4c59;
    border-radius: 4px; padding: 2px 8px; font-size: 11px; font-weight: 600;
}

QStatusBar { background: #e4e7eb; color: #3e4c59; }
"""
