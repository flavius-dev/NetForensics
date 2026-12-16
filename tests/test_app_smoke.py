from __future__ import annotations

from pathlib import Path

import pytest

from netforensics.app.bootstrap import bootstrap
from netforensics.config.settings import ConfigError
from netforensics.desktop.views.dashboard_view import DashboardView
from netforensics.desktop.views.planned_view import PlannedView
from netforensics.desktop.windows.main_window import SECTIONS, MainWindow


def test_bootstrap_prepares_data_directory(isolated_env: dict[str, str]) -> None:
    context = bootstrap(env=isolated_env)
    assert context.settings.database_path.is_file()
    assert context.log_file.is_file()
    assert context.schema_version >= 1


def test_bootstrap_rejects_bad_config(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        bootstrap(env={"NETFORENSICS_DATA_DIR": "relative/path"})


@pytest.mark.gui
def test_main_window_sections(qtbot, isolated_env: dict[str, str]) -> None:
    window = MainWindow(bootstrap(env=isolated_env))
    qtbot.addWidget(window)

    assert window.navigation.count() == len(SECTIONS) == 13
    assert isinstance(window.stack.widget(0), DashboardView)
    planned = {
        section.key
        for index, section in enumerate(SECTIONS)
        if isinstance(window.stack.widget(index), PlannedView)
    }
    assert planned == {s.key for s in SECTIONS} - {
        "dashboard",
        "cases",
        "evidence",
        "packets",
        "connections",
        "timeline",
        "findings",
        "dns",
        "http",
        "tls",
        "reports",
        "audit",
    }

    window.navigation.setCurrentRow(9)
    assert window.stack.currentIndex() == 9
    assert "Offline mode" in window.statusBar().currentMessage()


@pytest.mark.gui
def test_dashboard_shows_zero_counts(qtbot, isolated_env: dict[str, str]) -> None:
    window = MainWindow(bootstrap(env=isolated_env))
    qtbot.addWidget(window)
    qtbot.waitUntil(lambda: not window.dashboard.busy)
    values = {key: card.value_label.text() for key, card in window.dashboard.cards.items()}
    assert set(values.values()) == {"0"}
    assert "no analysis has been run yet" in window.dashboard.last_activity_label.text()
