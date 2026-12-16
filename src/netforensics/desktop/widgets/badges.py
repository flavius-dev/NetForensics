"""A table cell drawn as a coloured pill; the word is always written in it."""

from __future__ import annotations

from collections.abc import Mapping

from PySide6.QtCore import QModelIndex, QPersistentModelIndex, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QPainter, QPalette, QPen
from PySide6.QtWidgets import (
    QApplication,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QWidget,
)

from netforensics.desktop.theme import Badge

_PADDING = 9
_HEIGHT = 20


class BadgeDelegate(QStyledItemDelegate):
    def __init__(self, badges: Mapping[str, Badge], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._badges = badges

    def paint(
        self,
        painter: QPainter,
        option: QStyleOptionViewItem,
        index: QModelIndex | QPersistentModelIndex,
    ) -> None:
        options = QStyleOptionViewItem(option)
        self.initStyleOption(options, index)
        text = options.text
        badge = self._badges.get(text)
        if badge is None:
            super().paint(painter, option, index)
            return
        # The cell background (alternate row, selection) without the text.
        options.text = ""
        style = options.widget.style() if options.widget else QApplication.style()
        style.drawControl(QStyle.ControlElement.CE_ItemViewItem, options, painter, options.widget)

        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        width = min(options.fontMetrics.horizontalAdvance(text) + 2 * _PADDING, option.rect.width())
        height = min(_HEIGHT, option.rect.height())
        pill = QRectF(
            option.rect.x() + 4, option.rect.center().y() - height / 2 + 0.5, width, height
        )
        if badge.text is None:
            selected = bool(options.state & QStyle.StateFlag.State_Selected)
            role = QPalette.ColorRole.HighlightedText if selected else QPalette.ColorRole.Text
            painter.setPen(QPen(QColor(badge.fill), 1.5))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawRoundedRect(pill, height / 2, height / 2)
            painter.setPen(options.palette.color(role))
        else:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(badge.fill))
            painter.drawRoundedRect(pill, height / 2, height / 2)
            painter.setPen(QColor(badge.text))
        painter.drawText(pill, Qt.AlignmentFlag.AlignCenter, text)
        painter.restore()

    def sizeHint(
        self, option: QStyleOptionViewItem, index: QModelIndex | QPersistentModelIndex
    ) -> QSize:
        size = super().sizeHint(option, index)
        return QSize(size.width() + 2 * _PADDING, size.height())
