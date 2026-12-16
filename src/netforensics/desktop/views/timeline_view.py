"""Filterable chronological view of the active case."""

from __future__ import annotations

from PySide6.QtCore import QThreadPool
from PySide6.QtWidgets import QComboBox, QHBoxLayout, QLabel, QLineEdit, QPushButton, QWidget

from netforensics.core.errors import NetForensicsError
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.filters import parse_utc
from netforensics.core.formatting import endpoint_text, time_text
from netforensics.core.models import Case
from netforensics.core.navigation import NavigationService
from netforensics.core.timeline import (
    ENTRY_TYPES,
    TimelinePage,
    TimelineService,
)
from netforensics.desktop.theme import LINK_BADGES
from netforensics.desktop.views.common import (
    NavigationBar,
    RecordTable,
    scrolling,
    selectable_label,
    view_layout,
)
from netforensics.desktop.views.run_view import PAGE_SIZE
from netforensics.desktop.workers.task import BackgroundTask
from netforensics.storage.repositories.stats_repository import SEVERITY_LEVELS
from netforensics.storage.repositories.timeline_repository import TimelineFilter


class TimelineView(QWidget):
    def __init__(
        self,
        evidence: EvidenceService,
        timeline: TimelineService,
        navigation: NavigationService,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._evidence = evidence
        self._timeline = timeline
        self._navigation = navigation
        self._case: Case | None = None
        self._offset = 0
        self._total = 0
        self._task: BackgroundTask | None = None
        self._reload_again = False
        self._pool = QThreadPool(self)

        root = view_layout(
            self,
            "Timeline",
            "Events and connections from the latest complete TShark and Zeek analyses, in UTC. "
            "Links between the two are inferred and labelled exact, strong or probabilistic. "
            "Connection failures are derived from Zeek's connection state. Findings are placed "
            "at the first record they cover.",
        )
        root.addLayout(self._selector_row())
        root.addLayout(self._filter_row())

        self.status_label = selectable_label()
        root.addWidget(self.status_label)

        self.table = RecordTable(
            [
                "Time (UTC)",
                "Type",
                "Source",
                "Destination",
                "Protocol",
                "Seen by",
                "Link",
                "Frame",
                "Description",
            ]
        )
        self.table.badge_column("Link", LINK_BADGES)
        self.table.empty_text = "No entries. Analyze evidence, or loosen the filters."
        self.table.itemSelectionChanged.connect(self._selection_changed)
        root.addWidget(self.table, 1)

        root.addLayout(self._paging_row())

        self.details_label = selectable_label()
        root.addWidget(scrolling(self.details_label))
        self.navigation_bar = NavigationBar()
        root.addWidget(self.navigation_bar)
        self.refresh()

    def _selector_row(self) -> QHBoxLayout:
        first = QHBoxLayout()
        self.evidence_combo = QComboBox()
        self.evidence_combo.currentIndexChanged.connect(lambda _: self.load(0))
        self.type_combo = QComboBox()
        self.type_combo.addItem("all types", None)
        for name in ENTRY_TYPES:
            self.type_combo.addItem(name, name)
        first.addWidget(QLabel("Evidence"))
        first.addWidget(self.evidence_combo, 2)
        first.addWidget(QLabel("Type"))
        first.addWidget(self.type_combo, 1)
        self.severity_combo = QComboBox()
        self.severity_combo.addItem("any", None)
        for level in reversed(SEVERITY_LEVELS):
            self.severity_combo.addItem(level, level)
        self.severity_combo.setToolTip("Choosing a severity shows only findings.")
        first.addWidget(QLabel("Severity"))
        first.addWidget(self.severity_combo)
        return first

    def _filter_row(self) -> QHBoxLayout:
        second = QHBoxLayout()
        self.filter_edits: dict[str, QLineEdit] = {}
        for key, label, hint in (
            ("start", "From", "YYYY-MM-DD HH:MM:SS"),
            ("end", "To", "YYYY-MM-DD HH:MM:SS"),
            ("src", "Source IP", ""),
            ("dst", "Destination IP", ""),
            ("protocol", "Protocol", "tcp, dns…"),
        ):
            edit = QLineEdit()
            edit.setPlaceholderText(hint)
            edit.returnPressed.connect(lambda: self.load(0))
            self.filter_edits[key] = edit
            second.addWidget(QLabel(label))
            second.addWidget(edit, 1)
        self.apply_button = QPushButton("Apply")
        self.apply_button.clicked.connect(lambda: self.load(0))
        second.addWidget(self.apply_button)
        return second

    def _paging_row(self) -> QHBoxLayout:
        paging = QHBoxLayout()
        self.previous_button = QPushButton("Previous")
        self.next_button = QPushButton("Next")
        self.previous_button.clicked.connect(lambda: self.load(self._offset - PAGE_SIZE))
        self.next_button.clicked.connect(lambda: self.load(self._offset + PAGE_SIZE))
        self.page_label = QLabel()
        paging.addWidget(self.previous_button)
        paging.addWidget(self.next_button)
        paging.addWidget(self.page_label)
        paging.addStretch(1)
        return paging

    @property
    def busy(self) -> bool:
        return self._task is not None

    def set_case(self, case: Case | None) -> None:
        self._case = case
        self.refresh()

    def refresh(self) -> None:
        items = self._evidence.list_for_case(self._case.case_id) if self._case else []
        selected = self.evidence_combo.currentData()
        self.evidence_combo.blockSignals(True)
        self.evidence_combo.clear()
        for item in items:
            self.evidence_combo.addItem(item.file_name, item.evidence_id)
        self.evidence_combo.setCurrentIndex(
            max(self.evidence_combo.findData(selected), 0) if items else -1
        )
        self.evidence_combo.blockSignals(False)
        self.load(0)

    def load(self, offset: int) -> None:
        if self.busy:
            self._reload_again = True
            return
        evidence_id = self.evidence_combo.currentData()
        if evidence_id is None:
            self._show(None, 0)
            self.status_label.setText(
                "Nothing to show." if self._case else "No active case. Create or select one."
            )
            return
        try:
            text = {key: edit.text() for key, edit in self.filter_edits.items()}
            filters = TimelineFilter(
                start_ns=parse_utc(text["start"]),
                end_ns=parse_utc(text["end"]),
                src_ip=text["src"].strip() or None,
                dst_ip=text["dst"].strip() or None,
                protocol=text["protocol"].strip() or None,
                entry_type=self.type_combo.currentData(),
                severity=self.severity_combo.currentData(),
            )
        except NetForensicsError as exc:
            self.status_label.setText(str(exc))
            return
        offset = max(0, offset)
        task = BackgroundTask(
            lambda _progress, _cancelled: (
                self._timeline.page(evidence_id, filters, offset, PAGE_SIZE),
                offset,
            )
        )
        task.signals.succeeded.connect(self._loaded)
        task.signals.failed.connect(self._failed)
        self._task = task
        self.status_label.setText("Loading…")
        self._pool.start(task)

    def _done(self) -> None:
        self._task = None
        if self._reload_again:
            self._reload_again = False
            self.load(0)

    def _loaded(self, result: object) -> None:
        page, offset = result
        self._show(page, offset)
        if not page.engines:
            status = "No complete analysis for this evidence."
        else:
            status = f"{page.total:,} entries from {' and '.join(page.engines)}."
            if len(page.engines) == 1:
                status += " The other engine has no complete analysis, so nothing is correlated."
        self.status_label.setText(status)
        self._done()

    def _failed(self, message: str) -> None:
        self.status_label.setText(message)
        self._done()

    def _show(self, page: TimelinePage | None, offset: int) -> None:
        entries = page.entries if page else []
        self._offset, self._total = offset, page.total if page else 0
        self.table.clearSelection()
        self.table.set_rows(
            [
                (
                    e.key,
                    [
                        time_text(e.ts_ns),
                        e.entry_type,
                        endpoint_text(e.src_ip, e.src_port),
                        endpoint_text(e.dst_ip, e.dst_port),
                        e.protocol or "",
                        e.source,
                        "" if e.correlation == "none" else e.correlation,
                        "" if e.frame_number is None else str(e.frame_number),
                        e.description or "",
                    ],
                )
                for e in entries
            ]
        )
        self.previous_button.setEnabled(offset > 0)
        self.next_button.setEnabled(offset + PAGE_SIZE < self._total)
        self.page_label.setText(
            f"{offset + 1:,}-{offset + len(entries):,} of {self._total:,}" if entries else ""
        )

    def _selection_changed(self) -> None:
        key = self.table.selected_key()
        self.details_label.setText("\n".join(self._timeline.provenance(key)[:14]) if key else "")
        self.navigation_bar.set_targets(self._navigation.from_row(key) if key else [])

    def shutdown(self) -> None:
        self._reload_again = False
        self._pool.waitForDone()
