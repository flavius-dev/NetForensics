"""Qt application object setup."""

from __future__ import annotations

import sys
from collections.abc import Sequence

from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication, QStyleFactory

from netforensics import APP_NAME, __version__
from netforensics.desktop.theme import ICON_PATH, STYLESHEET, light_palette


def _identify_to_taskbar() -> None:
    """Without an own ID, Windows shows the Python icon on the taskbar."""
    if sys.platform == "win32":
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(f"{APP_NAME}.Desktop")


def create_qt_application(argv: Sequence[str]) -> QApplication:
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing
    _identify_to_taskbar()
    app = QApplication(list(argv))
    app.setWindowIcon(QIcon(str(ICON_PATH)))
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(__version__)
    app.setOrganizationName(APP_NAME)
    app.setStyle(QStyleFactory.create("Fusion"))
    app.setPalette(light_palette())
    app.setStyleSheet(STYLESHEET)
    return app
