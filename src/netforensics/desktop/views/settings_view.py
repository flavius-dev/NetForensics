"""Edit where the tools and data are, and the detection thresholds."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path

from PySide6.QtCore import Qt, QThreadPool
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from netforensics.config.detection import DetectionThresholds
from netforensics.config.editor import (
    RULE_IDS,
    SettingsForm,
    environment_overrides,
    load_form,
    save_form,
    threshold_text,
)
from netforensics.config.settings import (
    DEFAULT_ZEEK_PATH,
    VALID_LOG_LEVELS,
    VALID_THEMES,
    ConfigError,
)
from netforensics.core.detection import rules
from netforensics.core.engines.probe import probe_tshark, probe_zeek
from netforensics.desktop.theme import apply_theme
from netforensics.desktop.views.common import primary, selectable_label, view_layout
from netforensics.desktop.workers.task import BackgroundTask

_RULE_NAMES = {
    rule.rule_id: rule.name
    for rule in (rules.NET_001, rules.NET_002, rules.NET_003, rules.NET_004, rules.NET_005)
}
_THRESHOLD_LABELS = {
    "min_attempts": "Failed attempts, at least",
    "window_s": "Time window (seconds)",
    "min_ports": "Ports on one host, at least",
    "min_hosts": "Hosts on one port, at least",
    "min_failed_ratio": "Share that failed (0 to 1)",
    "min_queries": "Queries, at least",
    "min_subdomains": "Names under one domain, at least",
    "max_label_length": "Label longer than (characters)",
    "min_connections": "Connections, at least",
    "min_interval_s": "Interval, at least (seconds)",
    "max_deviation": "Allowed deviation (0 to 1)",
    "min_regular_ratio": "Share that is regular (0 to 1)",
    "min_bytes": "Bytes to one destination, at least",
}


def _row(*widgets: QWidget) -> QHBoxLayout:
    layout = QHBoxLayout()
    layout.addWidget(widgets[0], 1)
    for widget in widgets[1:]:
        layout.addWidget(widget)
    return layout


class SettingsView(QWidget):
    def __init__(
        self, settings_file: Path, env: Mapping[str, str], parent: QWidget | None = None
    ) -> None:
        super().__init__(parent)
        self._settings_file = settings_file
        self._env = env
        self._task: BackgroundTask | None = None
        self._pool = QThreadPool(self)

        root = view_layout(
            self,
            "Settings",
            "Saved to settings.json on this computer. The appearance changes at once; other "
            "changes take effect the next time NetForensics starts.",
        )
        file_label = selectable_label()
        file_label.setText(f"File: {settings_file}")
        root.addWidget(file_label)

        content = QWidget()
        groups = QVBoxLayout(content)
        groups.setContentsMargins(0, 0, 8, 0)
        groups.addWidget(self._general_group())
        groups.addWidget(self._tools_group())
        groups.addWidget(self._detection_group())
        groups.addStretch(1)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        scroll.setWidget(content)
        root.addWidget(scroll, 1)

        buttons = QHBoxLayout()
        self.save_button = primary(QPushButton("Save"))
        self.save_button.clicked.connect(self.save)
        revert_button = QPushButton("Discard changes")
        revert_button.clicked.connect(self.reload)
        buttons.addWidget(self.save_button)
        buttons.addWidget(revert_button)
        buttons.addStretch(1)
        root.addLayout(buttons)
        self.status_label = selectable_label()
        root.addWidget(self.status_label)

        self._lock_overridden()
        self.reload()

    def _general_group(self) -> QGroupBox:
        group = QGroupBox("General")
        form = QFormLayout(group)
        self.theme_box = QComboBox()
        for name in VALID_THEMES:
            self.theme_box.addItem(name.capitalize(), name)
        form.addRow("Appearance", self.theme_box)
        self.data_dir_edit = QLineEdit()
        self.data_dir_button = QPushButton("Browse…")
        self.data_dir_button.clicked.connect(self._choose_data_dir)
        form.addRow("Data folder", _row(self.data_dir_edit, self.data_dir_button))
        note = selectable_label()
        note.setText(
            "Holds the database, logs and reports. Changing it does not move existing cases."
        )
        note.setWordWrap(False)
        form.addRow("", note)
        self.log_level_box = QComboBox()
        self.log_level_box.addItems(VALID_LOG_LEVELS)
        form.addRow("Log level", self.log_level_box)
        return group

    def _tools_group(self) -> QGroupBox:
        group = QGroupBox("Analysis tools")
        form = QFormLayout(group)
        self.tshark_edit = QLineEdit()
        self.tshark_edit.setPlaceholderText("Empty: search PATH and Program Files")
        self.tshark_button = QPushButton("Browse…")
        self.tshark_button.clicked.connect(self._choose_tshark)
        self.test_tshark_button = QPushButton("Test TShark")
        self.test_tshark_button.clicked.connect(self.test_tshark)
        form.addRow(
            "TShark program",
            _row(self.tshark_edit, self.tshark_button, self.test_tshark_button),
        )
        self.zeek_edit = QLineEdit()
        self.zeek_edit.setPlaceholderText(DEFAULT_ZEEK_PATH)
        self.test_zeek_button = QPushButton("Test Zeek")
        self.test_zeek_button.clicked.connect(self.test_zeek)
        form.addRow("Zeek program (Linux path)", _row(self.zeek_edit, self.test_zeek_button))
        self.distro_edit = QLineEdit()
        self.distro_edit.setPlaceholderText("Empty: the default WSL distribution")
        form.addRow("WSL distribution", self.distro_edit)
        self.tool_status_label = selectable_label()
        form.addRow("", self.tool_status_label)
        return group

    def _detection_group(self) -> QGroupBox:
        group = QGroupBox("Detection thresholds")
        layout = QVBoxLayout(group)
        note = selectable_label()
        note.setText(
            "Heuristics that have not been validated on real traffic. They apply to new "
            "analyses; findings keep the values they were made with."
        )
        layout.addWidget(note)

        self.threshold_edits: dict[str, dict[str, QLineEdit]] = {}
        for rule_id in RULE_IDS:
            title = selectable_label()
            title.setText(f"{rule_id} · {_RULE_NAMES[rule_id]}")
            layout.addWidget(title)
            grid = QGridLayout()
            grid.setContentsMargins(16, 0, 0, 8)
            edits: dict[str, QLineEdit] = {}
            for index, name in enumerate(DetectionThresholds().for_rule(rule_id)):
                label = selectable_label()
                label.setText(_THRESHOLD_LABELS[name])
                edit = QLineEdit()
                edit.setMaximumWidth(120)
                edit.setAccessibleName(f"{rule_id} {_THRESHOLD_LABELS[name]}")
                row, column = divmod(index, 2)
                grid.addWidget(label, row, column * 2)
                grid.addWidget(edit, row, column * 2 + 1, Qt.AlignmentFlag.AlignLeft)
                edits[name] = edit
            grid.setColumnStretch(0, 1)
            grid.setColumnStretch(2, 1)
            layout.addLayout(grid)
            self.threshold_edits[rule_id] = edits

        self.defaults_button = QPushButton("Restore default thresholds")
        self.defaults_button.clicked.connect(self.restore_default_thresholds)
        layout.addWidget(self.defaults_button, alignment=Qt.AlignmentFlag.AlignLeft)
        return group

    def _lock_overridden(self) -> None:
        widgets: dict[str, list[QWidget]] = {
            "data_dir": [self.data_dir_edit, self.data_dir_button],
            "log_level": [self.log_level_box],
            "tshark_path": [self.tshark_edit, self.tshark_button],
            "zeek_path": [self.zeek_edit],
            "zeek_distro": [self.distro_edit],
        }
        for key, variable in environment_overrides(self._env).items():
            for widget in widgets[key]:
                widget.setEnabled(False)
                widget.setToolTip(f"Set by the environment variable {variable}.")

    def form(self) -> SettingsForm:
        return SettingsForm(
            data_dir=self.data_dir_edit.text(),
            log_level=self.log_level_box.currentText(),
            theme=self.theme_box.currentData(),
            tshark_path=self.tshark_edit.text(),
            zeek_path=self.zeek_edit.text(),
            zeek_distro=self.distro_edit.text(),
            detection={
                rule_id: {name: edit.text() for name, edit in edits.items()}
                for rule_id, edits in self.threshold_edits.items()
            },
        )

    def reload(self) -> None:
        """Show what is stored, dropping unsaved edits."""
        try:
            stored = load_form(self._settings_file, self._env)
        except ConfigError as exc:
            self.save_button.setEnabled(False)
            self.status_label.setText(str(exc))
            return
        self.save_button.setEnabled(True)
        self.data_dir_edit.setText(stored.data_dir)
        self.log_level_box.setCurrentText(stored.log_level)
        self.theme_box.setCurrentIndex(self.theme_box.findData(stored.theme))
        self.tshark_edit.setText(stored.tshark_path)
        self.zeek_edit.setText(stored.zeek_path)
        self.distro_edit.setText(stored.zeek_distro)
        self._show_thresholds(stored.detection)
        self.status_label.clear()
        self.tool_status_label.clear()

    def _show_thresholds(self, values: Mapping[str, Mapping[str, str]]) -> None:
        for rule_id, edits in self.threshold_edits.items():
            for name, edit in edits.items():
                edit.setText(values[rule_id][name])

    def restore_default_thresholds(self) -> None:
        self._show_thresholds(threshold_text(DetectionThresholds()))
        self.status_label.setText("Default thresholds shown. Press Save to keep them.")

    def save(self) -> None:
        try:
            changed = save_form(self.form(), self._settings_file, self._env)
        except (ConfigError, OSError) as exc:
            self.status_label.setText(f"Not saved. {exc}")
            return
        if "theme" in changed:
            apply_theme(QApplication.instance(), self.theme_box.currentData())
        if changed == ["theme"]:
            self.status_label.setText("Saved. The new appearance is in use.")
        elif changed:
            self.status_label.setText(
                f"Saved: {', '.join(changed)}. Restart NetForensics to apply the changes."
            )
        else:
            self.status_label.setText("Nothing changed.")

    def _choose_data_dir(self) -> None:
        chosen = QFileDialog.getExistingDirectory(self, "Data folder", self.data_dir_edit.text())
        if chosen:
            self.data_dir_edit.setText(str(Path(chosen)))

    def _choose_tshark(self) -> None:
        chosen, _ = QFileDialog.getOpenFileName(self, "TShark program")
        if chosen:
            self.tshark_edit.setText(str(Path(chosen)))

    @property
    def busy(self) -> bool:
        return self._task is not None

    def test_tshark(self) -> None:
        path = self.tshark_edit.text()
        self._test(lambda: probe_tshark(path))

    def test_zeek(self) -> None:
        path, distro = self.zeek_edit.text(), self.distro_edit.text()
        self._test(lambda: probe_zeek(path, distro))

    def _test(self, probe: Callable[[], str]) -> None:
        if self.busy:
            return
        task = BackgroundTask(lambda _progress, _cancelled: probe())
        task.signals.succeeded.connect(self._tested)
        task.signals.failed.connect(self._tested)
        self._task = task
        self._update_test_buttons()
        self.tool_status_label.setText("Testing…")
        self._pool.start(task)

    def _tested(self, message: str) -> None:
        self._task = None
        self._update_test_buttons()
        self.tool_status_label.setText(message)

    def _update_test_buttons(self) -> None:
        self.test_tshark_button.setEnabled(not self.busy)
        self.test_zeek_button.setEnabled(not self.busy)

    def shutdown(self) -> None:
        """Wait, so no worker outlives the window."""
        self._pool.waitForDone()
