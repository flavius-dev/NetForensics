"""Choose what goes into a report of the active case and write it."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, QThreadPool, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QCheckBox,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QWidget,
)

from netforensics.core.evidence.service import EvidenceService
from netforensics.core.models import Case, VerificationStatus
from netforensics.desktop.views.common import primary, selectable_label, view_layout
from netforensics.desktop.workers.task import BackgroundTask
from netforensics.reporting.service import FORMATS, ReportResult, ReportService


class ReportsView(QWidget):
    data_changed = Signal()

    def __init__(
        self, evidence: EvidenceService, reports: ReportService, parent: QWidget | None = None
    ) -> None:
        super().__init__(parent)
        self._evidence = evidence
        self._reports = reports
        self._case: Case | None = None
        self._task: BackgroundTask | None = None
        self._pool = QThreadPool(self)
        self.last_directory: Path | None = None

        root = view_layout(
            self,
            "Reports",
            "Built from the stored results of the latest complete analyses. The original "
            "files are hashed again first. Reports contain addresses and names seen in the "
            "captures; share them accordingly.",
        )
        root.addWidget(QLabel("Evidence to include"))
        self.evidence_list = QListWidget()
        self.evidence_list.itemChanged.connect(lambda _: self._update_controls())
        root.addWidget(self.evidence_list, 1)

        formats = QHBoxLayout()
        formats.addWidget(QLabel("Formats"))
        self.format_boxes: dict[str, QCheckBox] = {}
        for name in FORMATS:
            box = QCheckBox(name.upper())
            box.setChecked(True)
            box.toggled.connect(lambda _: self._update_controls())
            self.format_boxes[name] = box
            formats.addWidget(box)
        formats.addStretch(1)
        root.addLayout(formats)

        root.addWidget(
            QLabel("Analyst's statement (optional; goes into the report as your own words)")
        )
        self.statement_edit = QPlainTextEdit()
        root.addWidget(self.statement_edit, 1)

        buttons = QHBoxLayout()
        self.generate_button = primary(QPushButton("Generate report"))
        self.generate_button.clicked.connect(self.generate)
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.clicked.connect(self.cancel)
        self.open_button = QPushButton("Open folder")
        self.open_button.clicked.connect(self._open_folder)
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 1000)
        for widget in (self.generate_button, self.cancel_button, self.open_button):
            buttons.addWidget(widget)
        buttons.addWidget(self.progress_bar, 10)
        buttons.addStretch(1)
        root.addLayout(buttons)

        self.status_label = selectable_label()
        root.addWidget(self.status_label)
        self.refresh()

    @property
    def busy(self) -> bool:
        return self._task is not None

    def set_case(self, case: Case | None) -> None:
        if case is None or self._case is None or case.case_id != self._case.case_id:
            # Nothing written about one case may end up in the report of another.
            self.statement_edit.clear()
            self.status_label.clear()
            self.last_directory = None
            self.evidence_list.clear()
        self._case = case
        self.refresh()

    def chosen_evidence(self) -> list[str]:
        return [
            item.data(Qt.ItemDataRole.UserRole)
            for item in map(self.evidence_list.item, range(self.evidence_list.count()))
            if item.checkState() == Qt.CheckState.Checked
        ]

    def refresh(self) -> None:
        unchecked = {
            item.data(Qt.ItemDataRole.UserRole)
            for item in map(self.evidence_list.item, range(self.evidence_list.count()))
            if item.checkState() == Qt.CheckState.Unchecked
        }
        items = self._evidence.list_for_case(self._case.case_id) if self._case else []
        self.evidence_list.blockSignals(True)
        self.evidence_list.clear()
        for evidence in items:
            item = QListWidgetItem(evidence.file_name)
            item.setData(Qt.ItemDataRole.UserRole, evidence.evidence_id)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            checked = evidence.evidence_id not in unchecked
            item.setCheckState(Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked)
            self.evidence_list.addItem(item)
        self.evidence_list.blockSignals(False)
        if self._case is None:
            self.status_label.setText("No active case. Create or select one.")
        self._update_controls()

    def _update_controls(self) -> None:
        idle = not self.busy
        formats = any(box.isChecked() for box in self.format_boxes.values())
        self.generate_button.setEnabled(idle and formats and bool(self.chosen_evidence()))
        self.cancel_button.setVisible(not idle)
        self.progress_bar.setVisible(not idle)
        self.open_button.setVisible(idle and self.last_directory is not None)

    def generate(self) -> None:
        if self._case is None or self.busy:
            return
        case_id = self._case.case_id
        evidence_ids = self.chosen_evidence()
        formats = [name for name, box in self.format_boxes.items() if box.isChecked()]
        statement = self.statement_edit.toPlainText()
        task = BackgroundTask(
            lambda progress, cancelled: self._reports.generate(
                case_id, evidence_ids, formats, statement, progress, cancelled
            )
        )
        task.signals.progress.connect(self.progress_bar.setValue)
        task.signals.succeeded.connect(self._succeeded)
        task.signals.failed.connect(self._finished)
        task.signals.cancelled.connect(
            lambda: self._finished("Report cancelled. No files were kept.")
        )
        self._task = task
        self.last_directory = None
        self.progress_bar.setValue(0)
        self.status_label.setText("Generating the report…")
        self._update_controls()
        self._pool.start(task)

    def cancel(self) -> None:
        if self._task:
            self._task.cancel()

    def _succeeded(self, result: ReportResult) -> None:
        self.last_directory = result.directory
        message = f"Report written to {result.directory}\nFiles: {', '.join(result.files)}"
        altered = [
            f"{name} ({status})"
            for name, status in result.integrity.items()
            if status != VerificationStatus.MATCH
        ]
        if altered:
            message += (
                f"\nWARNING: integrity not confirmed for {', '.join(altered)}. The report says so."
            )
        self._finished(message)

    def _finished(self, message: str) -> None:
        self._task = None
        self.status_label.setText(message)
        self._update_controls()
        # Verification changed the status of the evidence.
        self.data_changed.emit()

    def _open_folder(self) -> None:
        if self.last_directory is not None:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.last_directory)))

    def shutdown(self) -> None:
        """Cancel and wait, so no worker outlives the window."""
        self.cancel()
        self._pool.waitForDone()
