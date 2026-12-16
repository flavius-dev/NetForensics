from __future__ import annotations

import json
from pathlib import Path

import pytest

from netforensics.config.settings import (
    ConfigError,
    default_config_dir,
    load_settings,
)


def write_settings(path: Path, payload: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_defaults_when_nothing_configured(tmp_path: Path) -> None:
    env = {"NETFORENSICS_CONFIG_DIR": str(tmp_path / "cfg"), "XDG_DATA_HOME": str(tmp_path)}
    settings = load_settings(env=env)
    assert settings.data_dir.is_absolute()
    assert settings.log_level == "INFO"
    assert settings.database_path.name == "netforensics.db"


def test_settings_file_is_used(tmp_path: Path) -> None:
    data_dir = tmp_path / "evidence-store"
    settings_file = write_settings(
        tmp_path / "settings.json", {"data_dir": str(data_dir), "log_level": "debug"}
    )
    settings = load_settings(settings_file=settings_file, env={})
    assert settings.data_dir == data_dir
    assert settings.log_level == "DEBUG"


def test_environment_overrides_file(tmp_path: Path) -> None:
    settings_file = write_settings(tmp_path / "settings.json", {"data_dir": str(tmp_path / "a")})
    env = {"NETFORENSICS_DATA_DIR": str(tmp_path / "b"), "NETFORENSICS_LOG_LEVEL": "WARNING"}
    settings = load_settings(settings_file=settings_file, env=env)
    assert settings.data_dir == tmp_path / "b"
    assert settings.log_level == "WARNING"


def test_config_dir_override() -> None:
    assert default_config_dir({"NETFORENSICS_CONFIG_DIR": "/x/y"}) == Path("/x/y")


@pytest.mark.parametrize(
    "payload",
    [
        {"data_dir": "relative/path"},
        {"data_dir": ""},
        {"data_dir": 42},
        {"log_level": "VERBOSE"},
        ["not", "an", "object"],
    ],
)
def test_invalid_settings_are_rejected(tmp_path: Path, payload: object) -> None:
    settings_file = write_settings(tmp_path / "settings.json", payload)
    with pytest.raises(ConfigError):
        load_settings(settings_file=settings_file, env={})


def test_malformed_json_is_rejected(tmp_path: Path) -> None:
    settings_file = tmp_path / "settings.json"
    settings_file.write_text("{not json", encoding="utf-8")
    with pytest.raises(ConfigError, match="not valid JSON"):
        load_settings(settings_file=settings_file, env={})


def test_data_dir_pointing_to_a_file_is_rejected(tmp_path: Path) -> None:
    a_file = tmp_path / "file.txt"
    a_file.write_text("x", encoding="utf-8")
    with pytest.raises(ConfigError, match="not a directory"):
        load_settings(env={"NETFORENSICS_DATA_DIR": str(a_file)})


def test_load_settings_does_not_create_directories(tmp_path: Path) -> None:
    data_dir = tmp_path / "not-yet"
    settings = load_settings(env={"NETFORENSICS_DATA_DIR": str(data_dir)})
    assert not data_dir.exists()
    settings.ensure_directories()
    for directory in (settings.data_dir, settings.logs_dir, settings.temp_dir, settings.cases_dir):
        assert directory.is_dir()
