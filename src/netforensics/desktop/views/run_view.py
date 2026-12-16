"""Common layout of the paged lists that show one analysis run."""

from __future__ import annotations

from datetime import UTC, datetime

from PySide6.QtCore import QThreadPool
from PySide6.QtWidgets import QComboBox, QHBoxLayout, QLabel, QPushButton, QWidget

from netforensics.core.analysis import AnalysisService
from netforensics.core.errors import NetForensicsError
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.filters import RecordFilter
from netforensics.core.models import AnalysisRun, Case, RunStatus
from netforensics.core.navigation import NavigationService, Target
from netforensics.desktop.views.common import (
    FilterBar,
    NavigationBar,
    RecordTable,
    selectable_label,
    view_layout,
)
from netforensics.desktop.workers.task import BackgroundTask

PAGE_SIZE = 500


def time_text(ts_ns: int) -> str:
    seconds, nanos = divmod(ts_ns, 1_000_000_000)
    try:
        moment = datetime.fromtimestamp(seconds, UTC)
    except (OverflowError, OSError, ValueError):
        return str(ts_ns)
    return f"{moment:%Y-%m-%d %H:%M:%S}.{nanos:09d}"


def endpoint_text(address: str | None, port: int | None) -> str:
    if address is None:
        return ""
    if port is None:
        return address
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


class RunView(QWidget):
    """Evidence and run selectors, a table with paging and a details line.

    Subclasses set ``engine``, ``noun`` and the four ``_``-methods below.
    """

    engine = ""
    noun = "records"

    def __init__(
        self,
        title: str,
        subtitle: str,
        headers: list[str],
        filter_fields: list[tuple[str, str, str]],
        evidence: EvidenceService,
        analysis: AnalysisService,
        navigation: NavigationService,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._evidence = evidence
        self._analysis = analysis
        self._navigation = navigation
        self._restriction: Target | None = None
        self._case: Case | None = None
        self._runs: dict[str, AnalysisRun] = {}
        self._offset = 0
        self._total = 0
        self._records: dict[str, object] = {}
        self._task: BackgroundTask | None = None
        self._pending: int | None = None
        self._pool = QThreadPool(self)

        root = view_layout(self, title, subtitle)
        selectors = QHBoxLayout()
        self.evidence_combo = QComboBox()
        self.run_combo = QComboBox()
        self.evidence_combo.currentIndexChanged.connect(self._load_runs)
        self.run_combo.currentIndexChanged.connect(self._run_changed)
        # ``activated`` is the analyst's own choice, not a refresh.
        self.evidence_combo.activated.connect(lambda _: self._set_restriction(None))
        self.run_combo.activated.connect(lambda _: self._set_restriction(None))
        for text, combo in (("Evidence", self.evidence_combo), ("Analysis", self.run_combo)):
            selectors.addWidget(QLabel(text))
            selectors.addWidget(combo, 1)
        root.addLayout(selectors)
        self.filters = FilterBar(filter_fields)
        self.filters.applied.connect(lambda: self.show_page(0))
        root.addWidget(self.filters)

        restriction = QHBoxLayout()
        self.restriction_label = selectable_label()
        self.show_all_button = QPushButton("Show all")
        self.show_all_button.clicked.connect(lambda: self._set_restriction(None))
        restriction.addWidget(self.restriction_label, 1)
        restriction.addWidget(self.show_all_button)
        root.addLayout(restriction)
        self.restriction_label.hide()
        self.show_all_button.hide()

        self.run_label = selectable_label()
        root.addWidget(self.run_label)

        self.table = RecordTable(headers)
        self.table.itemSelectionChanged.connect(self._selection_changed)
        root.addWidget(self.table, 1)

        paging = QHBoxLayout()
        self.previous_button = QPushButton("Previous")
        self.next_button = QPushButton("Next")
        self.previous_button.clicked.connect(lambda: self.show_page(self._offset - PAGE_SIZE))
        self.next_button.clicked.connect(lambda: self.show_page(self._offset + PAGE_SIZE))
        self.page_label = QLabel()
        paging.addWidget(self.previous_button)
        paging.addWidget(self.next_button)
        paging.addWidget(self.page_label)
        paging.addStretch(1)
        root.addLayout(paging)

        self.details_label = selectable_label()
        root.addWidget(self.details_label)
        self.navigation_bar = NavigationBar()
        root.addWidget(self.navigation_bar)

    # -- provided by subclasses -------------------------------------------

    def _count(self, run_id: str, filters: RecordFilter) -> int:
        """Runs on a worker thread."""
        raise NotImplementedError

    def _fetch(self, run_id: str, filters: RecordFilter, offset: int) -> list:
        """Runs on a worker thread."""
        raise NotImplementedError

    def _row(self, record: object) -> tuple[str, list[str]]:
        raise NotImplementedError

    def _details(self, run_id: str, key: str) -> list[str]:
        raise NotImplementedError

    def _targets(self, run: AnalysisRun, key: str) -> list[Target]:
        raise NotImplementedError

    # -- behaviour ----------------------------------------------------------

    def set_case(self, case: Case | None) -> None:
        self._case = case
        self._set_restriction(None, reload=False)
        self.refresh()

    def open(self, target: Target) -> None:
        """Show only the records ``target`` selects."""
        self.filters.blockSignals(True)
        self.filters.clear()
        self.filters.blockSignals(False)
        for combo, value in (
            (self.evidence_combo, target.evidence_id),
            (self.run_combo, target.run_id),
        ):
            index = combo.findData(value)
            if index >= 0:
                combo.setCurrentIndex(index)
        self._set_restriction(target)

    def _set_restriction(self, target: Target | None, reload: bool = True) -> None:
        self._restriction = target
        self.restriction_label.setText(f"Showing only {target.label}" if target else "")
        self.restriction_label.setVisible(target is not None)
        self.show_all_button.setVisible(target is not None)
        if reload:
            self.show_page(0)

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
        self._load_runs()

    def _load_runs(self) -> None:
        evidence_id = self.evidence_combo.currentData()
        runs = self._analysis.list_runs(evidence_id) if evidence_id else []
        # Cancelled runs have no results to show.
        runs = [
            run
            for run in runs
            if run.engine == self.engine and run.status is not RunStatus.CANCELLED
        ]
        self._runs = {run.run_id: run for run in runs}
        selected = self.run_combo.currentData()
        newest_known = self.run_combo.itemData(0)
        self.run_combo.blockSignals(True)
        self.run_combo.clear()
        for run in runs:
            started = (run.started_at_utc or "")[:19].replace("T", " ")
            self.run_combo.addItem(f"{started}  ·  {run.status}", run.run_id)
        # Jump to a new run; otherwise keep what the analyst chose.
        keep = self.run_combo.findData(selected)
        if runs and runs[0].run_id != newest_known:
            keep = 0
        self.run_combo.setCurrentIndex(max(keep, 0) if runs else -1)
        self.run_combo.blockSignals(False)
        self._run_changed()

    def _run(self) -> AnalysisRun | None:
        return self._runs.get(self.run_combo.currentData())

    def _run_changed(self) -> None:
        self.show_page(0)

    @property
    def busy(self) -> bool:
        return self._task is not None

    def show_page(self, offset: int) -> None:
        if self.busy:
            self._pending = offset
            return
        run = self._run()
        if run is None:
            self._records = {}
            self._show([], 0, 0)
            self.run_label.setText(
                "Nothing to show. Analyze evidence in Evidence Manager."
                if self._case
                else "No active case. Create or select one in Cases."
            )
            return
        try:
            filters = self.filters.value()
        except NetForensicsError as exc:
            self.run_label.setText(str(exc))
            return
        if self._restriction and self._restriction.filters:
            filters = filters.restricted_to(self._restriction.filters)

        def load(_progress: object, _cancelled: object) -> tuple:
            total = self._count(run.run_id, filters)
            start = max(0, min(offset, total - 1))
            return run, filters, self._fetch(run.run_id, filters, start), total, start

        task = BackgroundTask(load)
        task.signals.succeeded.connect(self._loaded)
        task.signals.failed.connect(self._failed)
        self._task = task
        self.run_label.setText("Loading…")
        self._pool.start(task)

    def _next_request(self) -> bool:
        self._task = None
        if self._pending is None:
            return False
        offset, self._pending = self._pending, None
        self.show_page(offset)
        return True

    def _loaded(self, result: object) -> None:
        if self._next_request():
            return  # the selection or filters changed meanwhile
        run, filters, records, total, offset = result
        rows = [self._row(record) for record in records]
        self._records = {key: record for (key, _), record in zip(rows, records, strict=True)}
        matching = "" if filters.empty else " matching the filters"
        if run.status is RunStatus.COMPLETED:
            text = f"Complete analysis: {total:,} {self.noun}{matching}."
        elif run.status is RunStatus.FAILED:
            text = f"INCOMPLETE analysis ({total:,} {self.noun}{matching}): {run.error_message}"
        else:
            text = "This analysis is still running or was interrupted; results are incomplete."
        self.run_label.setText(text)
        self._show(rows, total, offset)
        if self._restriction and len(rows) == 1:
            self.table.selectRow(0)

    def _failed(self, message: str) -> None:
        if not self._next_request():
            self.run_label.setText(message)

    def _show(self, rows: list[tuple[str, list[str]]], total: int, offset: int) -> None:
        self._offset, self._total = offset, total
        self.table.clearSelection()
        self.table.set_rows(rows)
        self.previous_button.setEnabled(offset > 0)
        self.next_button.setEnabled(offset + PAGE_SIZE < total)
        self.page_label.setText(
            f"{offset + 1:,}-{offset + len(rows):,} of {total:,}" if rows else ""
        )

    def _selection_changed(self) -> None:
        run = self._run()
        key = self.table.selected_key()
        if run is None or key is None or key not in self._records:
            self.details_label.clear()
            self.navigation_bar.set_targets([])
            return
        self.details_label.setText("\n".join(self._details(run.run_id, key)[:20]))
        self.navigation_bar.set_targets(self._targets(run, key))

    def shutdown(self) -> None:
        self._pending = None
        self._pool.waitForDone()
