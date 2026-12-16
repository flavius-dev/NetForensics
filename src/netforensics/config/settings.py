"""Application settings.

Resolution order for every setting (first match wins):

1. Environment variable (``NETFORENSICS_DATA_DIR``, ``NETFORENSICS_LOG_LEVEL``,
   ``NETFORENSICS_TSHARK_PATH``, ``NETFORENSICS_ZEEK_PATH``,
   ``NETFORENSICS_ZEEK_DISTRO``).
2. The user settings file (``settings.json`` in the platform config directory).
3. Built-in defaults.

The settings file only stores *where* things live and *how* the application
behaves. It never stores evidence, credentials or analysis results.

Invalid configuration raises :class:`ConfigError` instead of being silently
ignored: a forensic tool must not quietly fall back to a different data
directory than the one the analyst configured.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from netforensics.config.detection import DetectionThresholds, parse_thresholds

APP_DIR_NAME = "NetForensics"
SETTINGS_FILE_NAME = "settings.json"
DATABASE_FILE_NAME = "netforensics.db"

ENV_DATA_DIR = "NETFORENSICS_DATA_DIR"
ENV_LOG_LEVEL = "NETFORENSICS_LOG_LEVEL"
ENV_CONFIG_DIR = "NETFORENSICS_CONFIG_DIR"
ENV_TSHARK_PATH = "NETFORENSICS_TSHARK_PATH"
ENV_ZEEK_PATH = "NETFORENSICS_ZEEK_PATH"
ENV_ZEEK_DISTRO = "NETFORENSICS_ZEEK_DISTRO"
DEFAULT_ZEEK_PATH = "/opt/zeek/bin/zeek"

VALID_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
VALID_THEMES = ("dark", "light")
_KNOWN_KEYS = {
    "data_dir",
    "log_level",
    "tshark_path",
    "zeek_path",
    "zeek_distro",
    "detection",
    "theme",
}
_DISTRO_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")


class ConfigError(Exception):
    """Raised when the configuration is present but invalid."""


@dataclass(frozen=True, slots=True)
class AppSettings:
    """Immutable, validated application settings."""

    data_dir: Path
    log_level: str = "INFO"
    settings_file: Path | None = None
    tshark_path: Path | None = None
    """Explicit TShark executable; ``None`` means search for it."""
    zeek_path: str = DEFAULT_ZEEK_PATH
    """Zeek executable as a Linux path (inside WSL on Windows)."""
    zeek_distro: str | None = None
    """WSL distribution that has Zeek; ``None`` means the default one."""
    detection: DetectionThresholds = field(default_factory=DetectionThresholds)
    theme: str = "dark"

    @property
    def database_path(self) -> Path:
        return self.data_dir / DATABASE_FILE_NAME

    @property
    def logs_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def temp_dir(self) -> Path:
        """Root for per-analysis isolated temporary directories."""
        return self.data_dir / "temp"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"

    @property
    def cases_dir(self) -> Path:
        return self.data_dir / "cases"

    def ensure_directories(self) -> None:
        """Create the data directory tree if it does not exist yet."""
        for directory in (self.data_dir, self.logs_dir, self.temp_dir, self.cases_dir):
            directory.mkdir(parents=True, exist_ok=True)


def default_config_dir(env: Mapping[str, str] | None = None) -> Path:
    """Directory that holds ``settings.json`` (not the data)."""
    env = os.environ if env is None else env
    if override := env.get(ENV_CONFIG_DIR):
        return Path(override)
    if sys.platform == "win32":
        base = env.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(base) / APP_DIR_NAME
    base = env.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / APP_DIR_NAME.lower()


def default_data_dir(env: Mapping[str, str] | None = None) -> Path:
    """Fallback data directory when nothing is configured."""
    env = os.environ if env is None else env
    if sys.platform == "win32":
        base = env.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / APP_DIR_NAME
    base = env.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / APP_DIR_NAME.lower()


def read_settings_file(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        # utf-8-sig tolerates the BOM that Windows editors (e.g. Notepad) may add.
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Settings file is not valid JSON: {path} ({exc})") from exc
    except OSError as exc:
        raise ConfigError(f"Settings file cannot be read: {path} ({exc})") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"Settings file must contain a JSON object: {path}")
    unknown = set(raw) - _KNOWN_KEYS
    if unknown:
        # Unknown keys are not fatal (forward compatibility) but are reported.
        logging.getLogger(__name__).warning(
            "Ignoring unknown settings keys: %s", ", ".join(sorted(unknown))
        )
    return raw


def validate_data_dir(value: Any, source: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"data_dir from {source} must be a non-empty string")
    path = Path(value.strip()).expanduser()
    if not path.is_absolute():
        raise ConfigError(f"data_dir from {source} must be an absolute path, got: {value!r}")
    if path.exists() and not path.is_dir():
        raise ConfigError(f"data_dir from {source} exists but is not a directory: {path}")
    return path


def validate_log_level(value: Any, source: str) -> str:
    if not isinstance(value, str) or value.upper() not in VALID_LOG_LEVELS:
        raise ConfigError(
            f"log_level from {source} must be one of {', '.join(VALID_LOG_LEVELS)}, got: {value!r}"
        )
    return value.upper()


def validate_theme(value: Any, source: str) -> str:
    if value not in VALID_THEMES:
        raise ConfigError(
            f"theme from {source} must be one of {', '.join(VALID_THEMES)}, got: {value!r}"
        )
    return value


def validate_tool_path(value: Any, source: str) -> Path:
    # Existence is checked when the tool is used, so a missing tool never
    # prevents the application from starting.
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"tshark_path from {source} must be a non-empty string")
    path = Path(value.strip())
    if not path.is_absolute():
        raise ConfigError(f"tshark_path from {source} must be an absolute path, got: {value!r}")
    return path


def validate_zeek_path(value: Any, source: str) -> str:
    if not isinstance(value, str) or not value.startswith("/"):
        raise ConfigError(f"zeek_path from {source} must be an absolute Linux path, got: {value!r}")
    return value


def validate_distro(value: Any, source: str) -> str:
    if not isinstance(value, str) or not _DISTRO_NAME.fullmatch(value):
        raise ConfigError(f"zeek_distro from {source} is not a valid distribution name: {value!r}")
    return value


def load_settings(
    settings_file: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> AppSettings:
    """Load and validate settings. Does not create any directory."""
    env = os.environ if env is None else env
    settings_file = settings_file or default_config_dir(env) / SETTINGS_FILE_NAME
    file_values = read_settings_file(settings_file)

    if env.get(ENV_DATA_DIR):
        data_dir = validate_data_dir(env[ENV_DATA_DIR], f"${ENV_DATA_DIR}")
    elif "data_dir" in file_values:
        data_dir = validate_data_dir(file_values["data_dir"], str(settings_file))
    else:
        data_dir = default_data_dir(env)

    if env.get(ENV_LOG_LEVEL):
        log_level = validate_log_level(env[ENV_LOG_LEVEL], f"${ENV_LOG_LEVEL}")
    elif "log_level" in file_values:
        log_level = validate_log_level(file_values["log_level"], str(settings_file))
    else:
        log_level = "INFO"

    tshark_path = None
    if env.get(ENV_TSHARK_PATH):
        tshark_path = validate_tool_path(env[ENV_TSHARK_PATH], f"${ENV_TSHARK_PATH}")
    elif "tshark_path" in file_values:
        tshark_path = validate_tool_path(file_values["tshark_path"], str(settings_file))

    zeek_path = DEFAULT_ZEEK_PATH
    if env.get(ENV_ZEEK_PATH):
        zeek_path = validate_zeek_path(env[ENV_ZEEK_PATH], f"${ENV_ZEEK_PATH}")
    elif "zeek_path" in file_values:
        zeek_path = validate_zeek_path(file_values["zeek_path"], str(settings_file))

    zeek_distro = None
    if env.get(ENV_ZEEK_DISTRO):
        zeek_distro = validate_distro(env[ENV_ZEEK_DISTRO], f"${ENV_ZEEK_DISTRO}")
    elif "zeek_distro" in file_values:
        zeek_distro = validate_distro(file_values["zeek_distro"], str(settings_file))

    theme = "dark"
    if "theme" in file_values:
        theme = validate_theme(file_values["theme"], str(settings_file))

    detection = DetectionThresholds()
    if "detection" in file_values:
        try:
            detection = parse_thresholds(file_values["detection"])
        except ValueError as exc:
            raise ConfigError(f"detection in {settings_file}: {exc}") from exc

    return AppSettings(
        detection=detection,
        theme=theme,
        zeek_path=zeek_path,
        zeek_distro=zeek_distro,
        data_dir=data_dir,
        log_level=log_level,
        settings_file=settings_file,
        tshark_path=tshark_path,
    )
