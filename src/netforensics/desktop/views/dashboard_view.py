"""Dashboard: high-level overview of the local NetForensics database."""

from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import Qt, QThreadPool
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from netforensics.desktop.theme import SEVERITY_COLORS
from netforensics.desktop.workers.task import BackgroundTask
from netforensics.storage.repositories.stats_repository import SEVERITY_LEVELS, DashboardStats


class StatCard(QFrame):
    """A titled numeric tile."""

    def __init__(self, title: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("StatCard")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        title_label = QLabel(title.upper())
        title_label.setObjectName("StatCardTitle")
        self.value_label = QLabel("-")
        self.value_label.setObjectName("StatCardValue")
        self.value_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(title_label)
        layout.addWidget(self.value_label)

    def set_value(self, text: str) -> None:
        self.value_label.setText(text)


class DashboardView(QWidget):
    """Shows counts from the database.

    ``stats_provider`` is injected so the view never talks to SQLite directly.
    It runs on a worker thread, because counting many packets takes time.
    """

    def __init__(
        self,
        stats_provider: Callable[[], DashboardStats],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._stats_provider = stats_provider
        self._active_case_name: str | None = None
        self._task: BackgroundTask | None = None
        self._refresh_again = False
        self._pool = QThreadPool(self)

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(16)

        header = QHBoxLayout()
        title_box = QVBoxLayout()
        title = QLabel("Dashboard")
        title.setObjectName("ViewTitle")
        subtitle = QLabel("Overview of locally stored cases, evidence and analysis results.")
        subtitle.setObjectName("ViewSubtitle")
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        header.addLayout(title_box)
        header.addStretch(1)
        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.clicked.connect(self.refresh)
        header.addWidget(self.refresh_button, alignment=Qt.AlignmentFlag.AlignTop)
        root.addLayout(header)

        self.active_case_label = QLabel()
        self.active_case_label.setTextFormat(Qt.TextFormat.PlainText)
        self.active_case_label.setObjectName("ViewSubtitle")
        root.addWidget(self.active_case_label)

        grid = QGridLayout()
        grid.setSpacing(12)
        self.cards: dict[str, StatCard] = {
            "cases": StatCard("Cases"),
            "evidence_files": StatCard("Evidence files"),
            "packets": StatCard("Analyzed packets"),
            "connections": StatCard("Network connections"),
            "dns_queries": StatCard("DNS queries"),
            "findings": StatCard("Detection findings"),
        }
        for index, card in enumerate(self.cards.values()):
            grid.addWidget(card, index // 3, index % 3)
        root.addLayout(grid)

        severity_frame = QFrame()
        severity_frame.setObjectName("StatCard")
        severity_layout = QVBoxLayout(severity_frame)
        severity_layout.setContentsMargins(14, 12, 14, 12)
        severity_title = QLabel("FINDINGS BY SEVERITY")
        severity_title.setObjectName("StatCardTitle")
        severity_layout.addWidget(severity_title)
        row = QHBoxLayout()
        self.severity_labels: dict[str, QLabel] = {}
        for level in SEVERITY_LEVELS:
            label = QLabel()
            label.setStyleSheet(f"color: {SEVERITY_COLORS[level]}; font-weight: 600;")
            self.severity_labels[level] = label
            row.addWidget(label)
        row.addStretch(1)
        severity_layout.addLayout(row)
        root.addWidget(severity_frame)

        self.last_activity_label = QLabel()
        self.last_activity_label.setObjectName("ViewSubtitle")
        root.addWidget(self.last_activity_label)
        root.addStretch(1)

        self.refresh()

    def set_active_case(self, name: str | None) -> None:
        self._active_case_name = name
        self.refresh()

    @property
    def busy(self) -> bool:
        return self._task is not None

    def refresh(self) -> None:
        self.active_case_label.setText(
            f"Active case: {self._active_case_name or 'none selected'}"
            "  ·  counts below cover all cases (latest complete analysis of each file)"
        )
        if self.busy:
            self._refresh_again = True
            return
        task = BackgroundTask(lambda _progress, _cancelled: self._stats_provider())
        task.signals.succeeded.connect(self._show_stats)
        task.signals.failed.connect(self._failed)
        self._task = task
        self._pool.start(task)

    def shutdown(self) -> None:
        self._refresh_again = False
        self._pool.waitForDone()

    def _done(self) -> None:
        self._task = None
        if self._refresh_again:
            self._refresh_again = False
            self.refresh()

    def _failed(self, message: str) -> None:
        self.last_activity_label.setText(f"Counts could not be loaded: {message}")
        self._done()

    def _show_stats(self, stats: DashboardStats) -> None:
        for key, card in self.cards.items():
            card.set_value(f"{getattr(stats, key):,}")
        for level, label in self.severity_labels.items():
            label.setText(f"{level.capitalize()}: {stats.findings_by_severity.get(level, 0)}")
        self.last_activity_label.setText(
            f"Latest analysis activity: {stats.last_analysis_utc} (UTC)"
            if stats.last_analysis_utc
            else "Latest analysis activity: no analysis has been run yet"
        )
        self._done()
