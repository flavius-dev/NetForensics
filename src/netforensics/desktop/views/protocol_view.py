"""The DNS, HTTP and TLS analysis screens (one class, three configurations)."""

from __future__ import annotations

from PySide6.QtCore import QThreadPool
from PySide6.QtWidgets import QComboBox, QHBoxLayout, QLabel, QPushButton, QWidget

from netforensics.core.errors import NetForensicsError
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.formatting import endpoint_text, time_text
from netforensics.core.models import Case
from netforensics.core.navigation import NavigationService
from netforensics.core.protocols import PROTOCOLS, ProtocolPage, ProtocolService
from netforensics.core.timeline import TimelineService
from netforensics.desktop.views.common import (
    FilterBar,
    NavigationBar,
    RecordTable,
    scrolling,
    selectable_label,
    view_layout,
)
from netforensics.desktop.views.run_view import PAGE_SIZE
from netforensics.desktop.workers.task import BackgroundTask


class ProtocolView(QWidget):
    def __init__(
        self,
        protocol: str,
        evidence: EvidenceService,
        protocols: ProtocolService,
        timeline: TimelineService,
        navigation: NavigationService,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._protocol = protocol
        self._evidence = evidence
        self._protocols = protocols
        self._timeline = timeline
        self._navigation = navigation
        self._case: Case | None = None
        self._offset = 0
        self._task: BackgroundTask | None = None
        self._pending: int | None = None
        self._pool = QThreadPool(self)
        spec = PROTOCOLS[protocol]

        root = view_layout(self, spec.title, spec.subtitle)
        first = QHBoxLayout()
        self.evidence_combo = QComboBox()
        self.evidence_combo.currentIndexChanged.connect(lambda _: self.load(0))
        first.addWidget(QLabel("Evidence"))
        first.addWidget(self.evidence_combo, 1)
        root.addLayout(first)
        self.filters = FilterBar(
            [
                ("search", spec.search_label, ""),
                ("ip", "IP", "either side"),
                ("start", "From", "YYYY-MM-DD HH:MM:SS"),
                ("end", "To", "YYYY-MM-DD HH:MM:SS"),
            ]
        )
        self.filters.applied.connect(lambda: self.load(0))
        root.addWidget(self.filters)

        self.summary_label = selectable_label()
        root.addWidget(self.summary_label)
        self.status_label = selectable_label()
        root.addWidget(self.status_label)

        headers = ["Time (UTC)", "Source", "Destination", *spec.columns, "Seen by", "Frame"]
        self.table = RecordTable(headers)
        self.table.itemSelectionChanged.connect(self._selection_changed)
        root.addWidget(self.table, 1)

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
        root.addLayout(paging)

        self.details_label = selectable_label()
        root.addWidget(scrolling(self.details_label))
        self.navigation_bar = NavigationBar()
        root.addWidget(self.navigation_bar)
        self.refresh()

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
            self._pending = offset
            return
        evidence_id = self.evidence_combo.currentData()
        if evidence_id is None:
            self._show(None, 0)
            self.status_label.setText(
                "Nothing to show." if self._case else "No active case. Create or select one."
            )
            return
        try:
            filters = self.filters.value()
        except NetForensicsError as exc:
            self.status_label.setText(str(exc))
            return
        offset = max(0, offset)
        task = BackgroundTask(
            lambda _progress, _cancelled: (
                self._protocols.page(evidence_id, self._protocol, filters, offset, PAGE_SIZE),
                offset,
            )
        )
        task.signals.succeeded.connect(self._loaded)
        task.signals.failed.connect(self._failed)
        self._task = task
        self.status_label.setText("Loading…")
        self._pool.start(task)

    def _next_request(self) -> bool:
        self._task = None
        if self._pending is None:
            return False
        offset, self._pending = self._pending, None
        self.load(offset)
        return True

    def _loaded(self, result: object) -> None:
        if self._next_request():
            return
        page, offset = result
        self._show(page, offset)
        if not page.engines:
            status = "No complete analysis for this evidence."
        else:
            status = f"{page.total:,} rows from {' and '.join(page.engines)}."
        self.status_label.setText(status)

    def _failed(self, message: str) -> None:
        if not self._next_request():
            self.status_label.setText(message)

    def _show(self, page: ProtocolPage | None, offset: int) -> None:
        rows = page.rows if page else []
        total = page.total if page else 0
        self._offset = offset
        self.summary_label.setText("\n".join(page.summaries) if page else "")
        self.table.clearSelection()
        self.table.set_rows(
            [
                (
                    row.record.event_id,
                    [
                        time_text(row.record.ts_ns),
                        endpoint_text(row.record.src_ip, row.record.src_port),
                        endpoint_text(row.record.dst_ip, row.record.dst_port),
                        *row.cells,
                        row.seen_by,
                        "" if row.record.frame_number is None else str(row.record.frame_number),
                    ],
                )
                for row in rows
            ]
        )
        self.previous_button.setEnabled(offset > 0)
        self.next_button.setEnabled(offset + PAGE_SIZE < total)
        self.page_label.setText(
            f"{offset + 1:,}-{offset + len(rows):,} of {total:,}" if rows else ""
        )

    def _selection_changed(self) -> None:
        key = self.table.selected_key()
        self.details_label.setText("\n".join(self._timeline.provenance(key)[:10]) if key else "")
        self.navigation_bar.set_targets(self._navigation.from_row(key) if key else [])

    def shutdown(self) -> None:
        self._pending = None
        self._pool.waitForDone()
