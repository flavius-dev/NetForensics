"""Create or edit a case."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLineEdit,
    QPlainTextEdit,
    QWidget,
)

from netforensics.core.models import Case


class CaseDialog(QDialog):
    def __init__(self, case: Case | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Edit case" if case else "New case")
        self.setMinimumWidth(460)

        layout = QFormLayout(self)
        self.name_edit = QLineEdit(case.name if case else "")
        self.analyst_edit = QLineEdit((case.analyst or "") if case else "")
        self.description_edit = QPlainTextEdit((case.description or "") if case else "")
        self.description_edit.setTabChangesFocus(True)
        layout.addRow("Name", self.name_edit)
        layout.addRow("Analyst (optional)", self.analyst_edit)
        layout.addRow("Description", self.description_edit)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addRow(buttons)
        self.ok_button = buttons.button(QDialogButtonBox.StandardButton.Ok)
        self.name_edit.textChanged.connect(self._update_ok)
        self._update_ok()

    def _update_ok(self) -> None:
        self.ok_button.setEnabled(bool(self.name_edit.text().strip()))

    def values(self) -> tuple[str, str, str]:
        """``(name, description, analyst)``"""
        return (
            self.name_edit.text(),
            self.description_edit.toPlainText(),
            self.analyst_edit.text(),
        )
