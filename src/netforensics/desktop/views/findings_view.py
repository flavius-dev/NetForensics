"""Indicators found by the detection rules, with their supporting evidence."""

from __future__ import annotations

import json

from PySide6.QtCore import Qt, QThreadPool, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QWidget,
)

from netforensics.core.detection.service import DetectionService, FindingsReport
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.formatting import time_text
from netforensics.core.models import Case
from netforensics.core.navigation import NavigationService, Target
from netforensics.desktop.theme import SEVERITY_BADGES
from netforensics.desktop.views.common import (
    NavigationBar,
    RecordTable,
    selectable_label,
    view_layout,
)
from netforensics.desktop.workers.task import BackgroundTask
from netforensics.storage.repositories.finding_repository import Finding
from netforensics.storage.repositories.stats_repository import SEVERITY_LEVELS

_SHOWN_RECORDS = 50


class FindingsView(QWidget):
    data_changed = Signal()

    def __init__(
        self,
        evidence: EvidenceService,
        detection: DetectionService,
        navigation: NavigationService,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._evidence = evidence
        self._detection = detection
        self._navigation = navigation
        self._restriction: Target | None = None
        self._case: Case | None = None
        self._findings: dict[str, Finding] = {}
        self._task: BackgroundTask | None = None
        self._pool = QThreadPool(self)

        root = view_layout(
            self,
            "Detection Findings",
            "Rule-based indicators, not verdicts: each may have a legitimate explanation. "
            "Thresholds are heuristics and confidence is a fixed value per rule.",
        )
        bar = QHBoxLayout()
        self.evidence_combo = QComboBox()
        self.evidence_combo.currentIndexChanged.connect(lambda _: self.load())
        self.severity_combo = QComboBox()
        self.severity_combo.addItem("all severities", None)
        for level in reversed(SEVERITY_LEVELS):
            self.severity_combo.addItem(level, level)
        self.severity_combo.currentIndexChanged.connect(lambda _: self.load())
        self.run_button = QPushButton("Run detection")
        self.run_button.clicked.connect(self.run_detection)
        bar.addWidget(QLabel("Evidence"))
        bar.addWidget(self.evidence_combo, 2)
        bar.addWidget(QLabel("Severity"))
        bar.addWidget(self.severity_combo, 1)
        bar.addWidget(self.run_button)
        root.addLayout(bar)
        self.evidence_combo.activated.connect(lambda _: self._set_restriction(None))

        restriction = QHBoxLayout()
        self.restriction_label = selectable_label()
        self.show_all_button = QPushButton("Show all")
        self.show_all_button.clicked.connect(lambda: self._set_restriction(None))
        restriction.addWidget(self.restriction_label, 1)
        restriction.addWidget(self.show_all_button)
        root.addLayout(restriction)
        self.restriction_label.hide()
        self.show_all_button.hide()

        self.status_label = selectable_label()
        root.addWidget(self.status_label)

        self.table = RecordTable(
            ["Severity", "Rule", "First seen (UTC)", "Confidence", "Records", "Finding"]
        )
        self.table.badge_column("Severity", SEVERITY_BADGES)
        self.table.empty_text = "No findings to list. The line above says why."
        self.table.itemSelectionChanged.connect(self._selection_changed)
        # Plain text only: names and addresses come from untrusted captures.
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self.table)
        splitter.addWidget(self.details)
        splitter.setSizes([300, 300])
        root.addWidget(splitter, 1)
        self.navigation_bar = NavigationBar()
        root.addWidget(self.navigation_bar)
        self.refresh()

    @property
    def busy(self) -> bool:
        return self._task is not None

    def set_case(self, case: Case | None) -> None:
        self._case = case
        self._set_restriction(None, reload=False)
        self.refresh()

    def open(self, target: Target) -> None:
        """Show only the findings ``target`` names."""
        index = self.evidence_combo.findData(target.evidence_id)
        if index >= 0:
            self.evidence_combo.setCurrentIndex(index)
        self.severity_combo.setCurrentIndex(0)
        self._set_restriction(target)

    def _set_restriction(self, target: Target | None, reload: bool = True) -> None:
        self._restriction = target
        self.restriction_label.setText(f"Showing only {target.label}" if target else "")
        self.restriction_label.setVisible(target is not None)
        self.show_all_button.setVisible(target is not None)
        if reload:
            self.load()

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
        self.load()

    def load(self) -> None:
        evidence_id = self.evidence_combo.currentData()
        self.run_button.setEnabled(evidence_id is not None and not self.busy)
        if evidence_id is None:
            self._show(None)
            self.status_label.setText(
                "Nothing to show." if self._case else "No active case. Create or select one."
            )
            return
        report = self._detection.report(evidence_id, self.severity_combo.currentData())
        self._show(report)
        if not report.examined:
            status = "Detection has not run on the current analyses."
        elif report.findings and self._restriction:
            status = f"{len(self._findings):,} of {len(report.findings):,} findings shown."
        elif report.findings:
            status = f"{len(report.findings):,} findings."
        else:
            status = "No rule matched. This does not show that the traffic is harmless."
        if report.skipped_rules:
            status += f" Not evaluated without a Zeek analysis: {', '.join(report.skipped_rules)}."
        self.status_label.setText(status)

    def _show(self, report: FindingsReport | None) -> None:
        findings = report.findings if report else []
        if self._restriction:
            wanted = set(self._restriction.finding_ids)
            findings = [f for f in findings if f.finding_id in wanted]
        self._findings = {f.finding_id: f for f in findings}
        self.table.clearSelection()
        self.table.set_rows(
            [
                (
                    f.finding_id,
                    [
                        f.severity,
                        f.rule_id,
                        time_text(f.ts_first_ns),
                        f"{f.confidence:.1f}",
                        f"{f.evidence_total:,}",
                        f.title,
                    ],
                )
                for f in findings
            ]
        )
        if self._restriction and len(findings) == 1:
            self.table.selectRow(0)
        self._selection_changed()

    def _selection_changed(self) -> None:
        key = self.table.selected_key()
        finding = self._findings.get(key) if key else None
        if finding is None:
            self.details.clear()
            self.navigation_bar.set_targets([])
            return
        parameters = json.loads(finding.parameters_json)
        records = self._detection.supporting(finding.finding_id, _SHOWN_RECORDS)
        lines = [
            f"{finding.rule_id} v{finding.rule_version}: {finding.title}",
            finding.description,
            "",
            f"Why it triggered: {finding.explanation}",
            f"Limitations: {finding.limitations}",
            f"Time range (UTC): {time_text(finding.ts_first_ns)} to "
            f"{time_text(finding.ts_last_ns)}",
            f"Thresholds: {parameters['thresholds']}",
            "",
            f"Supporting records ({len(records)} of {finding.evidence_total:,} shown):",
        ]
        for record in records:
            lines.append(
                f"{time_text(record.ts_ns)}  {record.kind}  {record.summary}  "
                f"[frames: {record.frames_text}]"
            )
        self.details.setPlainText("\n".join(lines))
        self.navigation_bar.set_targets(self._navigation.from_finding(finding.finding_id))

    def run_detection(self) -> None:
        evidence_id = self.evidence_combo.currentData()
        if evidence_id is None or self.busy:
            return
        task = BackgroundTask(
            lambda _progress, cancelled: self._detection.run(evidence_id, cancelled)
        )
        task.signals.succeeded.connect(self._ran)
        task.signals.failed.connect(self._failed)
        task.signals.cancelled.connect(lambda: self._failed("Detection cancelled."))
        self._task = task
        self.run_button.setEnabled(False)
        self.status_label.setText("Running detection rules…")
        self._pool.start(task)

    def _ran(self, summary: object) -> None:
        self._task = None
        self.load()
        if summary is None:
            self.status_label.setText("This evidence has no complete analysis yet.")
        self.data_changed.emit()

    def _failed(self, message: str) -> None:
        self._task = None
        self.load()
        self.status_label.setText(message)

    def shutdown(self) -> None:
        if self._task:
            self._task.cancel()
        self._pool.waitForDone()
