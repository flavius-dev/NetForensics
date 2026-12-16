"""Case list: create, edit, change status and choose the active case."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QDialog, QHBoxLayout, QPushButton, QWidget

from netforensics.core.cases import CaseService
from netforensics.core.errors import NetForensicsError
from netforensics.core.models import Case, CaseStatus
from netforensics.desktop.dialogs.case_dialog import CaseDialog
from netforensics.desktop.views.common import RecordTable, primary, selectable_label, view_layout


class CasesView(QWidget):
    active_case_changed = Signal(object)  # Case | None

    def __init__(self, cases: CaseService, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._cases = cases
        self._by_id: dict[str, Case] = {}
        self.active_case: Case | None = None

        root = view_layout(
            self,
            "Cases",
            "Cases are stored locally. They can be closed or archived, never deleted.",
        )
        buttons = QHBoxLayout()
        self.new_button = primary(self._button(buttons, "New case…", self._new_case))
        self.edit_button = self._button(buttons, "Edit…", self._edit_case)
        self.activate_button = self._button(buttons, "Set as active", self.activate_selected)
        self.close_button = self._button(
            buttons, "Close", lambda: self.set_selected_status(CaseStatus.CLOSED)
        )
        self.archive_button = self._button(
            buttons, "Archive", lambda: self.set_selected_status(CaseStatus.ARCHIVED)
        )
        self.reopen_button = self._button(
            buttons, "Reopen", lambda: self.set_selected_status(CaseStatus.OPEN)
        )
        buttons.addStretch(1)
        root.addLayout(buttons)

        self.table = RecordTable(["Name", "Status", "Analyst", "Created (UTC)", "Description"])
        self.table.empty_text = "No cases yet. Press New case to start one."
        self.table.itemSelectionChanged.connect(self._update_buttons)
        self.table.cellDoubleClicked.connect(lambda *_: self.activate_selected())
        root.addWidget(self.table, 1)

        self.status_label = selectable_label()
        root.addWidget(self.status_label)
        self.refresh()

    def _button(self, layout: QHBoxLayout, text: str, slot: Callable[[], object]) -> QPushButton:
        button = QPushButton(text)
        button.clicked.connect(lambda: slot())
        layout.addWidget(button)
        return button

    def refresh(self) -> None:
        cases = self._cases.list_all()
        self._by_id = {case.case_id: case for case in cases}
        active_id = self.active_case.case_id if self.active_case else None
        self.table.set_rows(
            [
                (
                    case.case_id,
                    [
                        case.name + ("  (active)" if case.case_id == active_id else ""),
                        case.status,
                        case.analyst or "",
                        case.created_at_utc[:19].replace("T", " "),
                        " ".join((case.description or "").split()),
                    ],
                )
                for case in cases
            ]
        )

    def selected_case(self) -> Case | None:
        key = self.table.selected_key()
        return self._by_id.get(key) if key else None

    def _update_buttons(self) -> None:
        case = self.selected_case()
        status = case.status if case else None
        self.edit_button.setEnabled(status is CaseStatus.OPEN)
        self.activate_button.setEnabled(case is not None)
        self.close_button.setEnabled(status is CaseStatus.OPEN)
        self.archive_button.setEnabled(case is not None and status is not CaseStatus.ARCHIVED)
        self.reopen_button.setEnabled(case is not None and status is not CaseStatus.OPEN)

    def _run(self, action: Callable[[], Case]) -> Case | None:
        try:
            case = action()
        except (NetForensicsError, sqlite3.Error) as exc:
            self.status_label.setText(str(exc))
            return None
        self.status_label.clear()
        if self.active_case and self.active_case.case_id == case.case_id:
            self._set_active(case)
        else:
            self.refresh()
        return case

    def create_case(self, name: str, description: str = "", analyst: str = "") -> Case | None:
        """Create a case and make it the active one."""
        case = self._run(lambda: self._cases.create(name, description, analyst))
        if case:
            self._set_active(case)
            self.table.select_key(case.case_id)
        return case

    def activate_selected(self) -> None:
        case = self.selected_case()
        if case:
            self._set_active(case)

    def set_selected_status(self, status: CaseStatus) -> None:
        case = self.selected_case()
        if case:
            self._run(lambda: self._cases.set_status(case.case_id, status))

    def _set_active(self, case: Case) -> None:
        self.active_case = case
        self.refresh()
        self.active_case_changed.emit(case)

    def _new_case(self) -> None:
        dialog = CaseDialog(parent=self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.create_case(*dialog.values())

    def _edit_case(self) -> None:
        case = self.selected_case()
        if not case:
            return
        dialog = CaseDialog(case, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self._run(lambda: self._cases.update(case.case_id, *dialog.values()))
