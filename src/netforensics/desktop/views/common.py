"""Small widgets shared by the list views."""

from __future__ import annotations

import html
from collections.abc import Mapping, Sequence

from PySide6.QtCore import QEvent, Qt, Signal
from PySide6.QtGui import QPainter, QPalette
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from netforensics.core.filters import RecordFilter, parse_filter
from netforensics.core.navigation import Target
from netforensics.desktop.theme import Badge
from netforensics.desktop.widgets.badges import BadgeDelegate

_KEY_ROLE = Qt.ItemDataRole.UserRole


def view_layout(view: QWidget, title: str, subtitle: str) -> QVBoxLayout:
    """Standard view margins, title and subtitle."""
    root = QVBoxLayout(view)
    root.setContentsMargins(24, 20, 24, 20)
    root.setSpacing(12)
    title_label = QLabel(title)
    title_label.setObjectName("ViewTitle")
    subtitle_label = QLabel(subtitle)
    subtitle_label.setObjectName("ViewSubtitle")
    subtitle_label.setWordWrap(True)
    root.addWidget(title_label)
    root.addWidget(subtitle_label)
    return root


def primary(button: QPushButton) -> QPushButton:
    """Mark the main action of a view."""
    button.setProperty("primary", True)
    return button


def selectable_label() -> QLabel:
    """A wrapping plain-text label the analyst can copy from."""
    label = QLabel()
    label.setObjectName("ViewSubtitle")
    label.setWordWrap(True)
    # Values come from files and user input; never interpret them as rich text.
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return label


def scrolling(label: QLabel, height: int = 96) -> QScrollArea:
    """Keep a long text from squeezing the table above it."""
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setFrameShape(QScrollArea.Shape.NoFrame)
    area.setFixedHeight(height)
    label.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
    area.setWidget(label)
    return area


class FilterBar(QWidget):
    """Labelled text filters; ``applied`` fires on Enter, Apply or Clear."""

    applied = Signal()

    def __init__(self, fields: Sequence[tuple[str, str, str]], parent: QWidget | None = None):
        """``fields`` are ``(filter key, label, placeholder)``."""
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.edits: dict[str, QLineEdit] = {}
        for key, label, hint in fields:
            edit = QLineEdit()
            edit.setPlaceholderText(hint)
            edit.returnPressed.connect(self.applied)
            self.edits[key] = edit
            layout.addWidget(QLabel(label))
            layout.addWidget(edit, 1)
        apply_button = QPushButton("Apply")
        apply_button.clicked.connect(self.applied)
        clear_button = QPushButton("Clear")
        clear_button.clicked.connect(self.clear)
        layout.addWidget(apply_button)
        layout.addWidget(clear_button)

    def value(self) -> RecordFilter:
        """Raises ``ValidationError`` for text that is not a valid value."""
        return parse_filter({key: edit.text() for key, edit in self.edits.items()})

    def clear(self) -> None:
        for edit in self.edits.values():
            edit.clear()
        self.applied.emit()


class NavigationBar(QWidget):
    """Buttons leading from the selected record to related ones."""

    requested = Signal(object)
    """A ``Target``."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._layout = QHBoxLayout(self)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.addStretch(1)
        self.buttons: list[QPushButton] = []

    def set_targets(self, targets: Sequence[Target]) -> None:
        for button in self.buttons:
            self._layout.removeWidget(button)
            button.hide()
            button.deleteLater()
        self.buttons = []
        for position, target in enumerate(targets):
            button = QPushButton(target.button)
            # A tooltip renders anything that looks like markup, and labels can
            # carry names taken from the capture.
            button.setToolTip(f"<qt>{html.escape(target.label)}</qt>")
            button.clicked.connect(lambda _=False, t=target: self.requested.emit(t))
            self._layout.insertWidget(position, button)
            self.buttons.append(button)


class RecordTable(QTableWidget):
    """Read-only, single-selection table whose rows carry a record key."""

    def __init__(self, headers: Sequence[str], parent: QWidget | None = None) -> None:
        super().__init__(0, len(headers), parent)
        self.setHorizontalHeaderLabels(list(headers))
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setAlternatingRowColors(True)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.empty_text = "No rows to show."
        """Shown in the middle of the table while it has no rows."""
        self.verticalHeader().setVisible(False)
        header = self.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(True)
        self._content_width = 0

    def badge_column(self, header: str, badges: Mapping[str, Badge]) -> None:
        """Draw the known values of a column as badges."""
        for column in range(self.columnCount()):
            if self.horizontalHeaderItem(column).text() == header:
                self.setItemDelegateForColumn(column, BadgeDelegate(badges, self))

    def paintEvent(self, event: QEvent) -> None:
        super().paintEvent(event)
        if self.rowCount() or not self.empty_text:
            return
        painter = QPainter(self.viewport())
        painter.setPen(self.palette().color(QPalette.ColorRole.PlaceholderText))
        painter.drawText(
            self.viewport().rect().adjusted(24, 24, -24, -24),
            Qt.AlignmentFlag.AlignCenter | Qt.TextFlag.TextWordWrap,
            self.empty_text,
        )

    def _fill_width(self) -> None:
        """Stretch the last column into free space; otherwise let the table scroll."""
        fits = self._content_width <= self.viewport().width()
        self.horizontalHeader().setStretchLastSection(fits)

    def resizeEvent(self, event: QEvent) -> None:
        super().resizeEvent(event)
        self._fill_width()

    def set_rows(self, rows: Sequence[tuple[str, Sequence[str]]]) -> None:
        """Replace the content, keeping the selection if its key still exists."""
        selected = self.selected_key()
        self.blockSignals(True)
        self.clearSelection()
        self.setRowCount(len(rows))
        for row, (key, values) in enumerate(rows):
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setData(_KEY_ROLE, key)
                self.setItem(row, column, item)
        self.horizontalHeader().setStretchLastSection(False)
        self.resizeColumnsToContents()
        self._content_width = self.horizontalHeader().length()
        self._fill_width()
        self.blockSignals(False)
        if selected is not None:
            self.select_key(selected)
        self.itemSelectionChanged.emit()

    def select_key(self, key: str) -> None:
        for row in range(self.rowCount()):
            if self.item(row, 0).data(_KEY_ROLE) == key:
                self.selectRow(row)
                return

    def selected_key(self) -> str | None:
        items = self.selectedItems()
        return items[0].data(_KEY_ROLE) if items else None
