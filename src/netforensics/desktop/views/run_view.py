"""Common layout of the paged lists that show one analysis run."""

from __future__ import annotations

from datetime import UTC, datetime

from PySide6.QtWidgets import QComboBox, QHBoxLayout, QLabel, QPushButton, QWidget

from netforensics.core.analysis import AnalysisService
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.models import AnalysisRun, Case, RunStatus
from netforensics.desktop.views.common import RecordTable, selectable_label, view_layout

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
        evidence: EvidenceService,
        analysis: AnalysisService,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._evidence = evidence
        self._analysis = analysis
        self._case: Case | None = None
        self._runs: dict[str, AnalysisRun] = {}
        self._offset = 0
        self._total = 0

        root = view_layout(self, title, subtitle)
        selectors = QHBoxLayout()
        self.evidence_combo = QComboBox()
        self.run_combo = QComboBox()
        self.evidence_combo.currentIndexChanged.connect(self._load_runs)
        self.run_combo.currentIndexChanged.connect(self._run_changed)
        for text, combo in (("Evidence", self.evidence_combo), ("Analysis", self.run_combo)):
            selectors.addWidget(QLabel(text))
            selectors.addWidget(combo, 1)
        root.addLayout(selectors)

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

    # -- provided by subclasses -------------------------------------------

    def _count(self, run_id: str) -> int:
        raise NotImplementedError

    def _rows(self, run_id: str, offset: int) -> list[tuple[str, list[str]]]:
        raise NotImplementedError

    def _details(self, run_id: str, key: str) -> list[str]:
        raise NotImplementedError

    # -- behaviour ----------------------------------------------------------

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
        run = self._run()
        self._total = self._count(run.run_id) if run else 0
        if run is None:
            text = (
                "Nothing to show. Analyze evidence in Evidence Manager."
                if self._case
                else "No active case. Create or select one in Cases."
            )
        elif run.status is RunStatus.COMPLETED:
            text = f"Complete analysis: {self._total:,} {self.noun}."
        elif run.status is RunStatus.FAILED:
            text = f"INCOMPLETE analysis ({self._total:,} {self.noun}): {run.error_message}"
        else:
            text = "This analysis is still running or was interrupted; results are incomplete."
        self.run_label.setText(text)
        self.show_page(0)

    def show_page(self, offset: int) -> None:
        run = self._run()
        self._offset = max(0, min(offset, self._total - 1))
        rows = self._rows(run.run_id, self._offset) if run else []
        self.table.clearSelection()
        self.table.set_rows(rows)
        self.previous_button.setEnabled(self._offset > 0)
        self.next_button.setEnabled(self._offset + PAGE_SIZE < self._total)
        self.page_label.setText(
            f"{self._offset + 1:,}-{self._offset + len(rows):,} of {self._total:,}" if rows else ""
        )

    def _selection_changed(self) -> None:
        run = self._run()
        key = self.table.selected_key()
        if run is None or key is None:
            self.details_label.clear()
            return
        self.details_label.setText("\n".join(self._details(run.run_id, key)[:20]))
