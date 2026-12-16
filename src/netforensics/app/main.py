"""Desktop entry point (``netforensics`` / ``python -m netforensics``)."""

from __future__ import annotations

import logging
import sys

from PySide6.QtWidgets import QMessageBox

from netforensics import APP_NAME
from netforensics.app.application import create_qt_application
from netforensics.app.bootstrap import bootstrap
from netforensics.config.settings import ConfigError
from netforensics.logging_setup import LOGGER_NAME
from netforensics.storage.database import DatabaseError

logger = logging.getLogger(LOGGER_NAME)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv if argv is None else argv
    app = create_qt_application(argv)

    try:
        context = bootstrap()
    except (ConfigError, DatabaseError, OSError) as exc:
        # Logging may not be configured yet, so the user must see this directly.
        QMessageBox.critical(None, f"{APP_NAME} - startup error", str(exc))
        return 2

    # Imported after bootstrap so a startup failure does not need the full UI.
    from netforensics.desktop.windows.main_window import MainWindow

    window = MainWindow(context)
    window.show()
    exit_code = app.exec()
    logger.info("Application exited", extra={"exit_code": exit_code})
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
