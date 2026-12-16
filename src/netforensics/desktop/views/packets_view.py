"""Basic paged list of the packets of one analysis run."""

from __future__ import annotations

from datetime import UTC, datetime

from PySide6.QtWidgets import QComboBox, QHBoxLayout, QLabel, QPushButton, QWidget

from netforensics.core.analysis import AnalysisService
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.models import AnalysisRun, Case, Packet, RunStatus
from netforensics.desktop.views.common import RecordTable, selectable_label, view_layout

PAGE_SIZE = 500


def _time_text(ts_ns: int) -> str:
    seconds, nanos = divmod(ts_ns, 1_000_000_000)
    try:
        moment = datetime.fromtimestamp(seconds, UTC)
    except (OverflowError, OSError, ValueError):
        return str(ts_ns)
    return f"{moment:%Y-%m-%d %H:%M:%S}.{nanos:09d}"


def _endpoint(address: str | None, port: int | None) -> str:
    if address is None:
        return ""
    if port is None:
        return address
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


class PacketsView(QWidget):
    def __init__(
        self,
        evidence: EvidenceService,
        analysis: AnalysisService,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._evidence = evidence
        self._analysis = analysis
        self._case: Case | None = None
        self._runs: dict[str, AnalysisRun] = {}
        self._packets: dict[str, Packet] = {}
        self._first_frame = 1
        self._total = 0

        root = view_layout(
            self,
            "Packet Explorer",
            "Frame metadata reported by TShark for the active case. Times are UTC. "
            "Payloads are not stored and URL parameter values are masked. "
            "Filtering arrives in a later phase.",
        )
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

        self.table = RecordTable(
            ["Frame", "Time (UTC)", "Source", "Destination", "Protocol", "Length", "Info"]
        )
        self.table.itemSelectionChanged.connect(self._selection_changed)
        root.addWidget(self.table, 1)

        paging = QHBoxLayout()
        self.previous_button = QPushButton("Previous")
        self.next_button = QPushButton("Next")
        self.previous_button.clicked.connect(lambda: self._show_page(self._first_frame - PAGE_SIZE))
        self.next_button.clicked.connect(lambda: self._show_page(self._first_frame + PAGE_SIZE))
        self.page_label = QLabel()
        paging.addWidget(self.previous_button)
        paging.addWidget(self.next_button)
        paging.addWidget(self.page_label)
        paging.addStretch(1)
        root.addLayout(paging)

        self.details_label = selectable_label()
        root.addWidget(self.details_label)
        self.refresh()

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
        runs = [run for run in runs if run.status is not RunStatus.CANCELLED]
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
        self._total = self._analysis.packet_count(run.run_id) if run else 0
        if run is None:
            text = (
                "Nothing to show. Analyze evidence in Evidence Manager."
                if self._case
                else "No active case. Create or select one in Cases."
            )
        elif run.status is RunStatus.COMPLETED:
            text = f"Complete analysis: {self._total:,} packets."
        elif run.status is RunStatus.FAILED:
            text = f"INCOMPLETE analysis ({self._total:,} packets): {run.error_message}"
        else:
            text = "This analysis is still running or was interrupted; results are incomplete."
        self.run_label.setText(text)
        self._show_page(1)

    def _show_page(self, first_frame: int) -> None:
        run = self._run()
        self._first_frame = max(1, min(first_frame, self._total or 1))
        packets = (
            self._analysis.packet_page(run.run_id, self._first_frame, PAGE_SIZE) if run else []
        )
        self._packets = {str(p.frame_number): p for p in packets}
        self.table.clearSelection()
        self.table.set_rows(
            [
                (
                    str(p.frame_number),
                    [
                        str(p.frame_number),
                        _time_text(p.ts_ns),
                        _endpoint(p.src_ip, p.src_port),
                        _endpoint(p.dst_ip, p.dst_port),
                        p.protocol or "",
                        "" if p.frame_length is None else str(p.frame_length),
                        p.info or "",
                    ],
                )
                for p in packets
            ]
        )
        self.previous_button.setEnabled(self._first_frame > 1)
        self.next_button.setEnabled(self._first_frame + PAGE_SIZE <= self._total)
        self.page_label.setText(
            f"Frames {packets[0].frame_number:,}-{packets[-1].frame_number:,} of {self._total:,}"
            if packets
            else ""
        )

    def _selection_changed(self) -> None:
        run = self._run()
        packet = self._packets.get(self.table.selected_key() or "")
        if run is None or packet is None:
            self.details_label.clear()
            return
        lines = [
            f"Frame {packet.frame_number}  ·  epoch {packet.ts_original}"
            + (f"  ·  TCP flags {packet.tcp_flags}" if packet.tcp_flags else "")
        ]
        lines += [
            f"{event.event_type}: {event.description}  {event.details_json}"
            for event in self._analysis.frame_events(run.run_id, packet.frame_number)
        ]
        self.details_label.setText("\n".join(lines[:20]))
