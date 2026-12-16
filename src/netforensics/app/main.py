"""Desktop entry point (``netforensics`` / ``python -m netforensics``)."""

from __future__ import annotations

import logging
import sqlite3
import sys

from PySide6.QtWidgets import QMessageBox

from netforensics import APP_NAME
from netforensics.app.application import create_qt_application
from netforensics.app.bootstrap import bootstrap
from netforensics.app.instance import lock_data_dir
from netforensics.config.settings import ConfigError, load_settings
from netforensics.core.recovery import recover
from netforensics.desktop.pdf_process import RENDER_OPTION, run_renderer
from netforensics.desktop.theme import apply_theme
from netforensics.logging_setup import LOGGER_NAME
from netforensics.storage.database import DatabaseError

logger = logging.getLogger(LOGGER_NAME)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv if argv is None else argv
    if argv[1:2] == [RENDER_OPTION]:
        # The PDF child process: no window, no lock, no database.
        return run_renderer(argv[2:])
    app = create_qt_application(argv)

    try:
        # Taken before the database is opened and held until the process ends.
        lock = lock_data_dir(load_settings().data_dir)
        if lock is None:
            QMessageBox.information(
                None, APP_NAME, f"{APP_NAME} is already running with this data folder."
            )
            return 3
        context = bootstrap()
        recover(context.database, context.settings.temp_dir, context.settings.reports_dir)
    except (ConfigError, DatabaseError, OSError, sqlite3.Error) as exc:
        # Logging may not be configured yet, so the user must see this directly.
        QMessageBox.critical(None, f"{APP_NAME} - startup error", str(exc))
        return 2

    # Imported after bootstrap so a startup failure does not need the full UI.
    from netforensics.desktop.windows.main_window import MainWindow

    apply_theme(app, context.settings.theme)
    window = MainWindow(context)
    window.show()
    exit_code = app.exec()
    logger.info("Application exited", extra={"exit_code": exit_code})
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
