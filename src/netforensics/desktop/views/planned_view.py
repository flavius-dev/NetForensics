"""Placeholder for sections that are planned but not implemented yet.

Shown honestly as "planned" so the UI never suggests a capability that
does not exist.
"""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QLabel, QVBoxLayout, QWidget


class PlannedView(QWidget):
    def __init__(
        self,
        title: str,
        phase: int | None,
        summary: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(10)

        header = QHBoxLayout()
        title_label = QLabel(title)
        title_label.setObjectName("ViewTitle")
        badge = QLabel("Planned" if phase is None else f"Planned · Phase {phase}")
        badge.setObjectName("PlannedBadge")
        header.addWidget(title_label)
        header.addWidget(badge, alignment=Qt.AlignmentFlag.AlignVCenter)
        header.addStretch(1)
        root.addLayout(header)

        body = QLabel(summary)
        body.setObjectName("ViewSubtitle")
        body.setWordWrap(True)
        root.addWidget(body)
        root.addStretch(1)
