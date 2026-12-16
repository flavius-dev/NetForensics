from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest
from PySide6.QtGui import QIcon, QPalette

from netforensics.config.editor import load_form, save_form
from netforensics.config.settings import ConfigError, load_settings
from netforensics.core.engines.probe import probe_tshark, probe_zeek
from netforensics.core.errors import ToolError
from netforensics.desktop.theme import ICON_PATH, THEMES
from netforensics.desktop.views.settings_view import SettingsView


@pytest.fixture
def config_env(tmp_path: Path) -> dict[str, str]:
    """No data folder variable, so the file decides it."""
    return {"LOCALAPPDATA": str(tmp_path / "local"), "XDG_DATA_HOME": str(tmp_path / "local")}


@pytest.fixture
def settings_file(tmp_path: Path) -> Path:
    path = tmp_path / "config" / "settings.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"data_dir": str(tmp_path / "data"), "future_key": 1}))
    return path


def _stored(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_saving_an_unchanged_form_changes_nothing(settings_file, config_env) -> None:
    before = settings_file.read_bytes()
    assert save_form(load_form(settings_file, config_env), settings_file, config_env) == []
    assert settings_file.read_bytes() == before


def test_saved_values_are_loaded_again(tmp_path, settings_file, config_env) -> None:
    form = load_form(settings_file, config_env)
    detection = {rule: dict(values) for rule, values in form.detection.items()}
    detection["NET-002"]["min_ports"] = "50"
    detection["NET-005"]["min_bytes"] = "5000000000"
    tshark = tmp_path / "tshark.exe"
    changed = save_form(
        replace(
            form,
            data_dir=str(tmp_path / "other"),
            log_level="DEBUG",
            tshark_path=str(tshark),
            zeek_distro="Ubuntu-24.04",
            detection=detection,
        ),
        settings_file,
        config_env,
    )

    assert changed == ["data_dir", "detection", "log_level", "tshark_path", "zeek_distro"]
    assert (tmp_path / "other").is_dir()
    stored = _stored(settings_file)
    assert stored["future_key"] == 1
    # Only what differs from the defaults is written.
    assert stored["detection"] == {
        "NET-002": {"min_ports": 50},
        "NET-005": {"min_bytes": 5_000_000_000},
    }
    assert "zeek_path" not in stored
    loaded = load_settings(settings_file=settings_file, env=config_env)
    assert loaded.tshark_path == tshark
    assert loaded.detection.port_scan.min_ports == 50


@pytest.mark.parametrize(
    "changes",
    [
        {"data_dir": "relative/folder"},
        {"data_dir": ""},
        {"tshark_path": "tshark"},
        {"zeek_path": r"C:\zeek\zeek.exe"},
        {"zeek_distro": "a b; rm"},
    ],
)
def test_invalid_values_are_not_saved(settings_file, config_env, changes) -> None:
    before = settings_file.read_bytes()
    form = replace(load_form(settings_file, config_env), **changes)
    with pytest.raises(ConfigError):
        save_form(form, settings_file, config_env)
    assert settings_file.read_bytes() == before


@pytest.mark.parametrize("text", ["", "abc", "1.5", "0", "-3"])
def test_invalid_thresholds_are_not_saved(settings_file, config_env, text) -> None:
    before = settings_file.read_bytes()
    form = load_form(settings_file, config_env)
    detection = {rule: dict(values) for rule, values in form.detection.items()}
    detection["NET-001"]["min_attempts"] = text
    with pytest.raises(ConfigError, match="min_attempts"):
        save_form(replace(form, detection=detection), settings_file, config_env)
    assert settings_file.read_bytes() == before


def test_environment_values_are_not_written(tmp_path, settings_file, config_env) -> None:
    env = {**config_env, "NETFORENSICS_DATA_DIR": str(tmp_path / "from-env")}
    form = replace(load_form(settings_file, env), log_level="ERROR")
    assert save_form(form, settings_file, env) == ["log_level"]
    assert _stored(settings_file)["data_dir"] == str(tmp_path / "data")


def test_probe_rejects_bad_input() -> None:
    with pytest.raises(ToolError, match="absolute"):
        probe_tshark("tshark")
    with pytest.raises(ToolError, match="Linux path"):
        probe_zeek("zeek", "")
    with pytest.raises(ToolError, match="distribution"):
        probe_zeek("/opt/zeek/bin/zeek", "-u root")


def test_probe_reports_a_missing_tshark(tmp_path: Path) -> None:
    with pytest.raises(ToolError, match="does not exist"):
        probe_tshark(str(tmp_path / "tshark.exe"))


@pytest.mark.gui
def test_settings_view_saves_and_reports(qtbot, tmp_path, settings_file, config_env) -> None:
    view = SettingsView(settings_file, config_env)
    qtbot.addWidget(view)
    assert view.data_dir_edit.text() == str(tmp_path / "data")

    view.threshold_edits["NET-004"]["min_connections"].setText("x")
    view.save()
    assert view.status_label.text().startswith("Not saved.")

    view.restore_default_thresholds()
    view.log_level_box.setCurrentText("WARNING")
    view.save()
    assert "Restart NetForensics" in view.status_label.text()
    assert _stored(settings_file)["log_level"] == "WARNING"


@pytest.mark.gui
def test_settings_view_tests_a_tool_in_the_background(
    qtbot, tmp_path, settings_file, config_env
) -> None:
    view = SettingsView(settings_file, config_env)
    qtbot.addWidget(view)
    view.tshark_edit.setText(str(tmp_path / "missing.exe"))
    view.test_tshark()
    qtbot.waitUntil(lambda: not view.busy, timeout=30_000)
    assert "does not exist" in view.tool_status_label.text()
    assert view.test_tshark_button.isEnabled()
    view.shutdown()


@pytest.mark.gui
def test_settings_view_locks_environment_values(qtbot, settings_file, config_env) -> None:
    env = {**config_env, "NETFORENSICS_LOG_LEVEL": "ERROR"}
    view = SettingsView(settings_file, env)
    qtbot.addWidget(view)
    assert not view.log_level_box.isEnabled()
    assert view.data_dir_edit.isEnabled()


@pytest.mark.gui
def test_settings_view_changes_the_appearance_at_once(
    qtbot, qapp, settings_file, config_env
) -> None:
    before = qapp.palette(), qapp.styleSheet()
    view = SettingsView(settings_file, config_env)
    qtbot.addWidget(view)
    try:
        view.theme_box.setCurrentIndex(view.theme_box.findData("light"))
        view.save()
        assert view.status_label.text() == "Saved. The new appearance is in use."
        assert qapp.palette().color(QPalette.ColorRole.Window).lightness() > 200
        assert load_settings(settings_file=settings_file, env=config_env).theme == "light"
    finally:
        qapp.setPalette(before[0])
        qapp.setStyleSheet(before[1])


def test_unknown_theme_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    path.write_text('{"theme": "neon"}')
    with pytest.raises(ConfigError, match="theme"):
        load_settings(settings_file=path, env={})


@pytest.mark.gui
def test_application_icon_loads(qapp) -> None:
    for theme in THEMES:
        assert (ICON_PATH.parent / f"check-{theme}.png").is_file()
    icon = QIcon(str(ICON_PATH))
    assert not icon.isNull()
    assert not icon.pixmap(256, 256).isNull()
