"""Evidence of the active case: import, integrity verification and analysis."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QThreadPool, Signal
from PySide6.QtWidgets import QFileDialog, QHBoxLayout, QProgressBar, QPushButton, QWidget

from netforensics.core.analysis import AnalysisResult, AnalysisService
from netforensics.core.detection.service import DetectionService
from netforensics.core.errors import OperationCancelled
from netforensics.core.evidence.service import EvidenceService, VerificationResult
from netforensics.core.models import Case, CaseStatus, Evidence, RunStatus, VerificationStatus
from netforensics.desktop.theme import INTEGRITY_BADGES
from netforensics.desktop.views.common import RecordTable, primary, selectable_label, view_layout
from netforensics.desktop.workers.task import BackgroundTask, TaskFunction

_STATUS_TEXT = {
    VerificationStatus.UNVERIFIED: "not re-verified",
    VerificationStatus.MATCH: "match",
    VerificationStatus.MISMATCH: "MISMATCH",
    VerificationStatus.MISSING: "file missing",
    VerificationStatus.ERROR: "error",
}


_ENGINE_NAMES = {"tshark": "TShark", "zeek": "Zeek"}


def _analysis_message(result: AnalysisResult) -> str:
    name = _ENGINE_NAMES.get(result.engine, result.engine)
    if result.engine == "zeek":
        counts = f"{result.connections:,} connections, {result.events:,} records"
    else:
        counts = f"{result.packets:,} packets, {result.events:,} protocol events"
    if result.status is RunStatus.COMPLETED:
        return f"{name} analysis complete: {counts}."
    if result.status is RunStatus.CANCELLED:
        return f"{name} analysis cancelled; its partial results were removed."
    return f"{name} analysis FAILED and is incomplete ({counts}): {result.message}"


class EvidenceView(QWidget):
    data_changed = Signal()

    def __init__(
        self,
        evidence: EvidenceService,
        analysis: AnalysisService,
        detection: DetectionService,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._evidence = evidence
        self._analysis = analysis
        self._detection = detection
        self._case: Case | None = None
        self._items: dict[str, Evidence] = {}
        self._task: BackgroundTask | None = None
        self._pool = QThreadPool(self)

        root = view_layout(
            self,
            "Evidence Manager",
            "Original files stay where they are and are only read. "
            "NetForensics records their path, size and SHA-256.",
        )
        self.case_label = selectable_label()
        root.addWidget(self.case_label)

        buttons = QHBoxLayout()
        self.import_button = primary(QPushButton("Import capture…"))
        self.import_button.clicked.connect(self._choose_file)
        self.verify_button = QPushButton("Verify integrity")
        self.verify_button.clicked.connect(self.verify_selected)
        self.analyze_button = QPushButton("Analyze")
        self.analyze_button.clicked.connect(self.analyze_selected)
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.clicked.connect(self.cancel)
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 1000)
        for widget in (
            self.import_button,
            self.verify_button,
            self.analyze_button,
            self.cancel_button,
        ):
            buttons.addWidget(widget)
        buttons.addWidget(self.progress_bar, 10)
        buttons.addStretch(1)  # keeps the buttons compact while the bar is hidden
        root.addLayout(buttons)

        self.table = RecordTable(
            ["File", "Format", "Size (bytes)", "Imported (UTC)", "Integrity", "SHA-256"]
        )
        self.table.badge_column("Integrity", INTEGRITY_BADGES)
        self.table.itemSelectionChanged.connect(self._selection_changed)
        root.addWidget(self.table, 1)

        self.details_label = selectable_label()
        root.addWidget(self.details_label)
        self.status_label = selectable_label()
        root.addWidget(self.status_label)
        self.refresh()

    @property
    def busy(self) -> bool:
        return self._task is not None

    def set_case(self, case: Case | None) -> None:
        if (case and case.case_id) != (self._case and self._case.case_id):
            self.status_label.clear()
        self._case = case
        self.refresh()

    def refresh(self) -> None:
        case = self._case
        items = self._evidence.list_for_case(case.case_id) if case else []
        self._items = {item.evidence_id: item for item in items}
        if case:
            self.case_label.setText(f"Active case: {case.name} ({case.status})")
        else:
            self.case_label.setText("No active case. Create or select one in Cases.")
        self.table.empty_text = (
            "No evidence in this case. Press Import capture to add a PCAP or PCAPNG file."
            if case
            else "Choose a case in Cases first."
        )
        self.table.set_rows(
            [
                (
                    item.evidence_id,
                    [
                        item.file_name,
                        item.file_format,
                        f"{item.file_size_bytes:,}",
                        item.imported_at_utc[:19].replace("T", " "),
                        _STATUS_TEXT[item.last_verification_status],
                        item.sha256_at_import,
                    ],
                )
                for item in items
            ]
        )

    def _selected(self) -> Evidence | None:
        key = self.table.selected_key()
        return self._items.get(key) if key else None

    def _selection_changed(self) -> None:
        item = self._selected()
        self.details_label.setText(
            ""
            if item is None
            else f"Path: {item.original_path}\nSHA-256 at import: {item.sha256_at_import}\n"
            f"Last verified (UTC): {item.last_verified_at_utc or 'never'}"
        )
        self._update_controls()

    def _update_controls(self) -> None:
        idle = not self.busy
        is_open = self._case is not None and self._case.status is CaseStatus.OPEN
        self.import_button.setEnabled(idle and is_open)
        self.verify_button.setEnabled(idle and self._selected() is not None)
        self.analyze_button.setEnabled(idle and is_open and self._selected() is not None)
        self.cancel_button.setVisible(not idle)
        self.progress_bar.setVisible(not idle)

    def _choose_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Import capture", "", "Captures (*.pcap *.pcapng *.cap);;All files (*)"
        )
        if path:
            self.start_import(Path(path))

    def start_import(self, path: Path) -> None:
        case = self._case
        if case is None or self.busy:
            return
        self._start(
            f"Importing {path.name}: validating and hashing…",
            lambda progress, cancelled: self._evidence.import_evidence(
                case.case_id, path, progress=progress, is_cancelled=cancelled
            ),
        )

    def verify_selected(self) -> None:
        item = self._selected()
        if item is None or self.busy:
            return
        self._start(
            f"Verifying {item.file_name}…",
            lambda progress, cancelled: self._evidence.verify(
                item.evidence_id, progress=progress, is_cancelled=cancelled
            ),
        )

    def analyze_selected(self) -> None:
        item = self._selected()
        if item is None or self.busy:
            return

        def analyze(progress, cancelled):
            results, links = self._analysis.analyze_and_correlate(
                item.evidence_id, progress=progress, is_cancelled=cancelled
            )
            found = None
            if any(result.status is RunStatus.COMPLETED for result in results):
                try:
                    found = self._detection.run(item.evidence_id, cancelled)
                except OperationCancelled:
                    found = None
            return results, links, found

        self._start(f"Analyzing {item.file_name} with TShark, then Zeek…", analyze)

    def _start(self, message: str, function: TaskFunction) -> None:
        task = BackgroundTask(function)
        task.signals.progress.connect(self.progress_bar.setValue)
        task.signals.succeeded.connect(self._succeeded)
        task.signals.failed.connect(self._failed)
        task.signals.cancelled.connect(self._cancelled)
        self._task = task
        self.progress_bar.setValue(0)
        self.status_label.setText(message)
        self._update_controls()
        self._pool.start(task)

    def _finish(self, message: str) -> None:
        self._task = None
        self.status_label.setText(message)
        self.refresh()
        self.data_changed.emit()

    def _succeeded(self, result: object) -> None:
        if isinstance(result, VerificationResult):
            if result.status is VerificationStatus.MATCH:
                self._finish("Integrity verified: SHA-256 matches the value at import.")
            else:
                self._finish(f"INTEGRITY PROBLEM ({result.status}): {result.message}")
        elif isinstance(result, tuple):
            results, links, found = result
            lines = [_analysis_message(entry) for entry in results]
            if links is not None:
                lines.append(
                    f"Correlation: {links.exact:,} exact, {links.strong:,} strong, "
                    f"{links.probabilistic:,} probabilistic links."
                )
            elif [r.status for r in results] == [RunStatus.COMPLETED] * 2:
                lines.append("Correlation cancelled; the analyses are kept without links.")
            if found is not None:
                lines.append(f"Detection: {found.findings:,} findings.")
            self._finish("\n".join(lines))
        else:
            assert isinstance(result, Evidence)
            self._finish(f"Imported {result.file_name}.")

    def _failed(self, message: str) -> None:
        self._finish(message)

    def _cancelled(self) -> None:
        self._finish("Cancelled; nothing was recorded.")

    def cancel(self) -> None:
        if self._task:
            self._task.cancel()

    def shutdown(self) -> None:
        """Cancel and wait, so no worker outlives the window."""
        self.cancel()
        self._pool.waitForDone()
