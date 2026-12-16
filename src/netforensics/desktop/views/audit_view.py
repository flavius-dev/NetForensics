"""Audit log viewer with hash-chain verification."""

from __future__ import annotations

from PySide6.QtCore import QThreadPool
from PySide6.QtWidgets import QHBoxLayout, QPushButton, QWidget

from netforensics.core.audit import AuditService
from netforensics.core.audit_chain import ChainVerification
from netforensics.desktop.views.common import RecordTable, selectable_label, view_layout
from netforensics.desktop.workers.task import BackgroundTask

_SHOWN_ENTRIES = 1000


class AuditView(QWidget):
    def __init__(self, audit: AuditService, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._audit = audit
        self._task: BackgroundTask | None = None
        self._pool = QThreadPool(self)

        root = view_layout(
            self,
            "Audit Log",
            "Hash-chained record of actions. It is tamper-evident, not tamper-proof: "
            "note the head hash outside the application to detect a rewritten or "
            f"shortened log. The newest {_SHOWN_ENTRIES:,} entries are listed; "
            "verification covers all of them.",
        )
        buttons = QHBoxLayout()
        self.verify_button = QPushButton("Verify chain")
        self.verify_button.clicked.connect(self.start_verification)
        buttons.addWidget(self.verify_button)
        buttons.addStretch(1)
        root.addLayout(buttons)

        self.result_label = selectable_label()
        root.addWidget(self.result_label)
        self.table = RecordTable(["#", "Time (UTC)", "Action", "Entity", "Entity ID", "Details"])
        self.table.empty_text = "No actions recorded yet."
        self.table.itemSelectionChanged.connect(self._selection_changed)
        root.addWidget(self.table, 1)
        self.details_label = selectable_label()
        root.addWidget(self.details_label)
        self._details: dict[str, str] = {}

    @property
    def busy(self) -> bool:
        return self._task is not None

    def refresh(self) -> None:
        entries = self._audit.recent(_SHOWN_ENTRIES)
        self._details = {
            str(e.entry_id): f"{e.details_json}\nEntry hash: {e.entry_hash}" for e in entries
        }
        self.table.set_rows(
            [
                (
                    str(e.entry_id),
                    [
                        str(e.entry_id),
                        e.ts_utc[:19].replace("T", " "),
                        e.action,
                        e.entity_type or "",
                        e.entity_id or "",
                        e.details_json,
                    ],
                )
                for e in entries
            ]
        )

    def _selection_changed(self) -> None:
        key = self.table.selected_key()
        self.details_label.setText(self._details.get(key, "") if key else "")

    def start_verification(self) -> None:
        if self.busy:
            return
        task = BackgroundTask(lambda _progress, cancelled: self._audit.verify(cancelled))
        task.signals.succeeded.connect(self._verified)
        task.signals.failed.connect(self._failed)
        task.signals.cancelled.connect(self._cancelled)
        self._task = task
        self.verify_button.setEnabled(False)
        self.result_label.setText("Verifying…")
        self._pool.start(task)

    def _finish(self, message: str) -> None:
        self._task = None
        self.verify_button.setEnabled(True)
        self.result_label.setText(message)

    def _verified(self, result: ChainVerification) -> None:
        if result.ok:
            self._finish(
                f"Chain consistent: {result.entries_checked:,} entries verified.\n"
                f"Head hash: {result.head_hash}"
            )
        else:
            where = f" at entry {result.broken_entry_id}" if result.broken_entry_id else ""
            self._finish(f"CHAIN BROKEN{where}: {result.reason}")

    def _failed(self, message: str) -> None:
        self._finish(message)

    def _cancelled(self) -> None:
        self._finish("Verification cancelled.")

    def shutdown(self) -> None:
        if self._task:
            self._task.cancel()
        self._pool.waitForDone()
