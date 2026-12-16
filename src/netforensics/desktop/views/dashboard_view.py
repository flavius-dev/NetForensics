"""Dashboard: what is stored, and when the chosen capture's traffic happened."""

from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import Qt, QThreadPool, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from netforensics.core.activity import CaseOverview
from netforensics.core.models import Case
from netforensics.core.navigation import Target
from netforensics.desktop.theme import SEVERITY_BADGES
from netforensics.desktop.views.common import primary, view_layout
from netforensics.desktop.widgets.activity_chart import ActivityChart
from netforensics.desktop.workers.task import BackgroundTask
from netforensics.storage.repositories.finding_repository import Finding
from netforensics.storage.repositories.stats_repository import SEVERITY_LEVELS, DashboardStats

_STEPS = (
    ("Create a case", "Cases group the captures of one investigation."),
    ("Import a capture", "A PCAP or PCAPNG file. It is only read, never changed."),
    ("Analyze it", "TShark and Zeek extract the records; rules point out what to check."),
)


class StatCard(QFrame):
    """A titled numeric tile."""

    def __init__(self, title: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("StatCard")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(2)
        self.value_label = QLabel("-")
        self.value_label.setObjectName("StatCardValue")
        self.value_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        title_label = QLabel(title)
        title_label.setObjectName("StatCardTitle")
        layout.addWidget(self.value_label)
        layout.addWidget(title_label)

    def set_value(self, text: str) -> None:
        self.value_label.setText(text)


class DashboardView(QWidget):
    """Counts for all cases, and the activity of one capture of the active case.

    The providers are injected so the view never talks to SQLite directly. They
    run on a worker thread, because counting many packets takes time.
    """

    requested = Signal(object)
    """A ``Target``: the analyst clicked a finding."""
    section_requested = Signal(str)

    def __init__(
        self,
        stats_provider: Callable[[], DashboardStats],
        overview_provider: Callable[[str, str | None], CaseOverview] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._stats_provider = stats_provider
        self._overview_provider = overview_provider
        self._case: Case | None = None
        self._evidence_id: str | None = None
        self._task: BackgroundTask | None = None
        self._refresh_again = False
        self._pool = QThreadPool(self)

        root = view_layout(self, "Dashboard", "")
        self.active_case_label = root.itemAt(1).widget()
        self.active_case_label.setTextFormat(Qt.TextFormat.PlainText)

        tiles = QHBoxLayout()
        tiles.setSpacing(10)
        self.cards: dict[str, StatCard] = {
            "cases": StatCard("Cases"),
            "evidence_files": StatCard("Evidence files"),
            "packets": StatCard("Packets"),
            "connections": StatCard("Connections"),
            "dns_queries": StatCard("DNS queries"),
            "findings": StatCard("Findings"),
        }
        for card in self.cards.values():
            tiles.addWidget(card, 1)
        root.addLayout(tiles)

        severities = QHBoxLayout()
        severities.addWidget(QLabel("Findings by severity"))
        self.severity_labels: dict[str, QLabel] = {}
        for level in SEVERITY_LEVELS:
            label = QLabel()
            self.severity_labels[level] = label
            severities.addWidget(label)
        severities.addStretch(1)
        root.addLayout(severities)

        root.addWidget(self._activity_panel(), 1)

        footer = QHBoxLayout()
        self.last_activity_label = QLabel()
        self.last_activity_label.setObjectName("ViewSubtitle")
        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.clicked.connect(self.refresh)
        footer.addWidget(self.last_activity_label, 1)
        footer.addWidget(self.refresh_button)
        root.addLayout(footer)

        self.refresh()

    def _activity_panel(self) -> QFrame:
        panel = QFrame()
        panel.setObjectName("StatCard")
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(16, 12, 16, 12)

        header = QHBoxLayout()
        title = QLabel("Packets over time")
        title.setObjectName("PanelTitle")
        self.evidence_combo = QComboBox()
        self.evidence_combo.setAccessibleName("Capture shown in the chart")
        self.evidence_combo.setMinimumWidth(220)
        self.evidence_combo.activated.connect(self._choose_evidence)
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(self.evidence_combo)
        layout.addLayout(header)

        self.chart = ActivityChart()
        self.chart.finding_clicked.connect(self._open_finding)
        self.panel_stack = QStackedWidget()
        self.panel_stack.addWidget(self._start_page())
        self.panel_stack.addWidget(self.chart)
        layout.addWidget(self.panel_stack, 1)
        return panel

    def _start_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addStretch(1)
        self.hint_label = QLabel()
        self.hint_label.setObjectName("ViewSubtitle")
        self.hint_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.hint_label)
        row = QWidget()
        row.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        steps = QHBoxLayout(row)
        steps.setSpacing(24)
        steps.addStretch(1)
        for number, (name, text) in enumerate(_STEPS, start=1):
            column = QVBoxLayout()
            column.setSpacing(4)
            for content, style in (
                (str(number), "StepNumber"),
                (name, "PanelTitle"),
                (text, "ViewSubtitle"),
            ):
                label = QLabel(content)
                label.setObjectName(style)
                label.setWordWrap(True)
                label.setFixedWidth(180)
                column.addWidget(label, alignment=Qt.AlignmentFlag.AlignTop)
            column.addStretch(1)
            steps.addLayout(column)
        steps.addStretch(1)
        layout.addWidget(row)
        self.start_button = primary(QPushButton())
        self.start_button.clicked.connect(
            lambda: self.section_requested.emit("evidence" if self._case else "cases")
        )
        layout.addWidget(self.start_button, alignment=Qt.AlignmentFlag.AlignCenter)
        layout.addStretch(1)
        return page

    def set_active_case(self, case: Case | None) -> None:
        if (case and case.case_id) != (self._case and self._case.case_id):
            self._evidence_id = None
        self._case = case
        self.refresh()

    @property
    def busy(self) -> bool:
        return self._task is not None

    def refresh(self) -> None:
        name = self._case.name if self._case else "none selected"
        self.active_case_label.setText(
            f"Active case: {name}  ·  the counts cover all cases "
            "(latest complete analysis of each file)"
        )
        if self.busy:
            self._refresh_again = True
            return
        case_id = self._case.case_id if self._case else None
        evidence_id = self._evidence_id
        overview = self._overview_provider

        def load(_progress: object, _cancelled: object) -> tuple:
            found = overview(case_id, evidence_id) if overview and case_id else CaseOverview()
            return self._stats_provider(), case_id, found

        task = BackgroundTask(load)
        task.signals.succeeded.connect(self._loaded)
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

    def _loaded(self, result: object) -> None:
        stats, case_id, overview = result
        self._show_stats(stats)
        # A case chosen while loading gets its own refresh.
        if case_id == (self._case.case_id if self._case else None):
            self._show_overview(overview)
        self._done()

    def _show_stats(self, stats: DashboardStats) -> None:
        for key, card in self.cards.items():
            card.set_value(f"{getattr(stats, key):,}")
        for level, label in self.severity_labels.items():
            count = stats.findings_by_severity.get(level, 0)
            label.setText(f"{level.capitalize()}: {count}")
            badge = SEVERITY_BADGES[level]
            label.setStyleSheet(
                f"background: {badge.fill}; color: {badge.text}; border-radius: 9px; "
                "padding: 1px 9px;"
                if count
                else "padding: 1px 9px;"
            )
        self.last_activity_label.setText(
            f"Latest analysis activity: {stats.last_analysis_utc} (UTC)"
            if stats.last_analysis_utc
            else "Latest analysis activity: no analysis has been run yet"
        )

    def _show_overview(self, overview: CaseOverview) -> None:
        self._evidence_id = overview.evidence_id
        self.evidence_combo.clear()
        for evidence_id, file_name in overview.evidence:
            self.evidence_combo.addItem(file_name, evidence_id)
        self.evidence_combo.setCurrentIndex(self.evidence_combo.findData(overview.evidence_id))
        self.evidence_combo.setVisible(bool(overview.evidence))

        self.chart.set_activity(overview.activity, list(overview.findings))
        if overview.activity is not None:
            self.panel_stack.setCurrentWidget(self.chart)
            return
        self.panel_stack.setCurrentIndex(0)
        if self._case is None:
            hint, button = "Three steps to the first findings.", "Go to Cases"
        elif not overview.evidence:
            hint, button = "This case has no evidence yet.", "Go to Evidence Manager"
        else:
            hint = "This capture has no complete TShark analysis yet."
            button = "Go to Evidence Manager"
        self.hint_label.setText(hint)
        self.start_button.setText(button)

    def _choose_evidence(self, index: int) -> None:
        self._evidence_id = self.evidence_combo.itemData(index)
        self.refresh()

    def _open_finding(self, finding: Finding) -> None:
        self.requested.emit(
            Target(
                "findings",
                "Show finding",
                finding.title,
                self._evidence_id,
                finding_ids=(finding.finding_id,),
            )
        )
