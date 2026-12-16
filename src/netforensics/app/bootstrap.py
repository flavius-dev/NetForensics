"""Composition root: builds the application context without any GUI.

Keeping this free of Qt means the same initialization is used by the desktop
app, by tests and (later) by command-line tools.
"""

from __future__ import annotations

import logging
import os
import platform
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from netforensics import APP_NAME, __version__
from netforensics.config.settings import AppSettings, load_settings
from netforensics.logging_setup import LOGGER_NAME, configure_logging
from netforensics.storage.database import Database

logger = logging.getLogger(LOGGER_NAME)


@dataclass(frozen=True, slots=True)
class AppContext:
    """Long-lived services shared by the application layers."""

    settings: AppSettings
    database: Database
    schema_version: int
    log_file: Path
    env: Mapping[str, str] = field(default_factory=lambda: os.environ)
    """The environment the settings were resolved from."""


def bootstrap(
    settings_file: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> AppContext:
    """Load settings, prepare directories, configure logging and migrate the DB.

    Raises ``ConfigError`` or ``DatabaseError`` on unrecoverable problems.
    """
    settings = load_settings(settings_file=settings_file, env=env)
    settings.ensure_directories()
    log_file = configure_logging(settings.logs_dir, settings.log_level)

    logger.info(
        "%s %s starting",
        APP_NAME,
        __version__,
        extra={
            "python": platform.python_version(),
            "platform": platform.platform(),
            "data_dir": str(settings.data_dir),
        },
    )

    database = Database(settings.database_path)
    schema_version = database.migrate()
    logger.info("Database ready", extra={"schema_version": schema_version})

    return AppContext(
        settings=settings,
        database=database,
        schema_version=schema_version,
        log_file=log_file,
        env=os.environ if env is None else env,
    )
