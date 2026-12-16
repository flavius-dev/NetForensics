"""Read and write ``settings.json`` for the Settings screen.

Values are checked with the same rules the start-up uses, so the screen cannot
save a file the application would then refuse to load. Keys the screen does not
know are kept. A setting that comes from an environment variable is left alone.
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from netforensics.config import settings as config
from netforensics.config.detection import DetectionThresholds, parse_thresholds
from netforensics.logging_setup import LOGGER_NAME

logger = logging.getLogger(LOGGER_NAME)

RULE_IDS = ("NET-001", "NET-002", "NET-003", "NET-004", "NET-005")
_SOURCE = "the Settings screen"
_ENVIRONMENT = {
    "data_dir": config.ENV_DATA_DIR,
    "log_level": config.ENV_LOG_LEVEL,
    "tshark_path": config.ENV_TSHARK_PATH,
    "zeek_path": config.ENV_ZEEK_PATH,
    "zeek_distro": config.ENV_ZEEK_DISTRO,
}


@dataclass(frozen=True, slots=True)
class SettingsForm:
    """The settings as the text shown in the form; empty means "use the default"."""

    data_dir: str
    log_level: str
    tshark_path: str
    zeek_path: str
    zeek_distro: str
    detection: Mapping[str, Mapping[str, str]]
    """Rule ID to threshold name to value."""
    theme: str = "dark"


def environment_overrides(env: Mapping[str, str]) -> dict[str, str]:
    """Setting name to the environment variable that currently decides it."""
    return {key: variable for key, variable in _ENVIRONMENT.items() if env.get(variable)}


def threshold_text(thresholds: DetectionThresholds) -> dict[str, dict[str, str]]:
    return {
        rule_id: {name: str(value) for name, value in thresholds.for_rule(rule_id).items()}
        for rule_id in RULE_IDS
    }


def load_form(settings_file: Path, env: Mapping[str, str]) -> SettingsForm:
    """What the application would use if it were started now."""
    loaded = config.load_settings(settings_file=settings_file, env=env)
    return SettingsForm(
        data_dir=str(loaded.data_dir),
        log_level=loaded.log_level,
        tshark_path=str(loaded.tshark_path or ""),
        zeek_path=loaded.zeek_path,
        zeek_distro=loaded.zeek_distro or "",
        detection=threshold_text(loaded.detection),
        theme=loaded.theme,
    )


def _changed_thresholds(form: SettingsForm) -> dict[str, dict[str, int | float]]:
    """Only the values that differ from the defaults, so new defaults still apply."""
    defaults = DetectionThresholds()
    changed: dict[str, dict[str, int | float]] = {}
    for rule_id, values in form.detection.items():
        for name, default in defaults.for_rule(rule_id).items():
            text = values[name].strip()
            try:
                number = type(default)(text)
            except ValueError:
                kind = "number" if isinstance(default, float) else "whole number"
                raise config.ConfigError(
                    f"{rule_id}.{name} must be a {kind}, got: {text!r}"
                ) from None
            if number != default:
                changed.setdefault(rule_id, {})[name] = number
    try:
        parse_thresholds(changed)
    except ValueError as exc:
        raise config.ConfigError(str(exc)) from exc
    return changed


def _file_values(
    form: SettingsForm, stored: Mapping[str, Any], env: Mapping[str, str]
) -> dict[str, Any]:
    """The new content of the file; a value of ``None`` removes the key."""
    data_dir = config.validate_data_dir(form.data_dir, _SOURCE)
    log_level = config.validate_log_level(form.log_level, _SOURCE)
    tshark = form.tshark_path.strip()
    zeek = form.zeek_path.strip()
    distro = form.zeek_distro.strip()
    theme = config.validate_theme(form.theme, _SOURCE)
    keep_data_dir = "data_dir" in stored or data_dir != config.default_data_dir(env)
    values: dict[str, Any] = {
        "data_dir": str(data_dir) if keep_data_dir else None,
        "log_level": log_level if "log_level" in stored or log_level != "INFO" else None,
        "tshark_path": str(config.validate_tool_path(tshark, _SOURCE)) if tshark else None,
        "zeek_path": None,
        "zeek_distro": config.validate_distro(distro, _SOURCE) if distro else None,
        "detection": _changed_thresholds(form) or None,
        "theme": theme if "theme" in stored or theme != "dark" else None,
    }
    if zeek and zeek != config.DEFAULT_ZEEK_PATH:
        values["zeek_path"] = config.validate_zeek_path(zeek, _SOURCE)
    overridden = environment_overrides(env)
    return {key: value for key, value in values.items() if key not in overridden}


def save_form(form: SettingsForm, settings_file: Path, env: Mapping[str, str]) -> list[str]:
    """Write the file and return the names of the settings that changed.

    Raises ``ConfigError`` for an invalid value and ``OSError`` when the data
    folder or the file cannot be written; the old file is then untouched.
    """
    stored = config.read_settings_file(settings_file)
    updated = dict(stored)
    for key, value in _file_values(form, stored, env).items():
        if value is None:
            updated.pop(key, None)
        else:
            updated[key] = value
    changed = sorted(k for k in stored.keys() | updated.keys() if stored.get(k) != updated.get(k))
    if not changed:
        return []
    if "data_dir" in changed and "data_dir" in updated:
        # Fail now, not at the next start when this screen cannot be opened.
        Path(updated["data_dir"]).mkdir(parents=True, exist_ok=True)

    settings_file.parent.mkdir(parents=True, exist_ok=True)
    partial = settings_file.with_name(settings_file.name + ".tmp")
    partial.write_text(
        json.dumps(updated, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    os.replace(partial, settings_file)
    logger.info("Settings saved", extra={"changed": changed})
    return changed
