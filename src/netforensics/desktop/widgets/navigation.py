"""Sidebar entries: a line icon, a title and, before a group, its heading.

Headings are painted as part of the first item of their group, so a list row is
always the same as the index of its view. The icons are drawn here.
"""

from __future__ import annotations

from collections.abc import Mapping

from PySide6.QtCore import QModelIndex, QPersistentModelIndex, QPointF, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QStyle, QStyledItemDelegate, QStyleOptionViewItem, QWidget

from netforensics.desktop.theme import (
    SIDEBAR_ACCENT,
    SIDEBAR_MUTED,
    SIDEBAR_SELECTED,
    SIDEBAR_TEXT,
)

KEY_ROLE = Qt.ItemDataRole.UserRole
_ROW = 33
_HEADING = 24


def _lines(path: QPainterPath, *points: tuple[float, float]) -> None:
    path.moveTo(*points[0])
    for point in points[1:]:
        path.lineTo(*point)


def glyph(key: str) -> QPainterPath:
    """A line drawing on a 16 x 16 grid."""
    p = QPainterPath()
    if key == "dashboard":
        for x, y in ((1, 1), (9, 1), (1, 9), (9, 9)):
            p.addRoundedRect(QRectF(x, y, 6, 6), 1.5, 1.5)
    elif key == "cases":
        _lines(p, (1, 4), (6, 4), (8, 6), (15, 6), (15, 14), (1, 14), (1, 4))
    elif key == "evidence":
        _lines(p, (3, 1), (10, 1), (13, 4), (13, 15), (3, 15), (3, 1))
        _lines(p, (6, 9), (8, 11), (11, 7))
    elif key == "packets":
        for y in (3, 8, 13):
            _lines(p, (1, y), (4, y))
            _lines(p, (7, y), (15, y))
    elif key == "connections":
        for centre in (QPointF(3, 8), QPointF(13, 3), QPointF(13, 13)):
            p.addEllipse(centre, 2, 2)
        _lines(p, (5, 7), (11, 4))
        _lines(p, (5, 9), (11, 12))
    elif key == "dns":
        p.addEllipse(QPointF(8, 8), 7, 7)
        p.addEllipse(QPointF(8, 8), 3.2, 7)
        _lines(p, (1, 8), (15, 8))
    elif key == "http":
        _lines(p, (2, 5), (14, 5))
        _lines(p, (11, 2), (14, 5), (11, 8))
        _lines(p, (14, 11), (2, 11))
        _lines(p, (5, 8), (2, 11), (5, 14))
    elif key == "tls":
        p.addRoundedRect(QRectF(3, 7, 10, 8), 1.5, 1.5)
        p.moveTo(5, 7)
        p.lineTo(5, 4.5)
        p.cubicTo(5, 0.5, 11, 0.5, 11, 4.5)
        p.lineTo(11, 7)
    elif key == "timeline":
        _lines(p, (3, 1), (3, 15))
        for y in (3, 8, 13):
            p.addEllipse(QPointF(3, y), 1.5, 1.5)
            _lines(p, (7, y), (15, y))
    elif key == "findings":
        _lines(p, (8, 1), (15, 14), (1, 14), (8, 1))
        _lines(p, (8, 6), (8, 9.5))
        _lines(p, (8, 11.8), (8, 12))
    elif key == "reports":
        _lines(p, (3, 1), (13, 1), (13, 15), (3, 15), (3, 1))
        for y in (5, 8, 11):
            _lines(p, (6, y), (10, y))
    elif key == "audit":
        p.addRoundedRect(QRectF(1, 5, 8, 6), 3, 3)
        p.addRoundedRect(QRectF(7, 5, 8, 6), 3, 3)
    elif key == "settings":
        for y, x in ((3, 10), (8, 5), (13, 11)):
            _lines(p, (1, y), (x - 2, y))
            _lines(p, (x + 2, y), (15, y))
            p.addEllipse(QPointF(x, y), 2, 2)
    return p


class NavigationDelegate(QStyledItemDelegate):
    def __init__(self, headings: Mapping[str, str], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._headings = headings
        """Section key that starts a group, to the heading of the group."""

    def sizeHint(
        self, option: QStyleOptionViewItem, index: QModelIndex | QPersistentModelIndex
    ) -> QSize:
        heading = _HEADING if index.data(KEY_ROLE) in self._headings else 0
        return QSize(0, _ROW + heading)

    def paint(
        self,
        painter: QPainter,
        option: QStyleOptionViewItem,
        index: QModelIndex | QPersistentModelIndex,
    ) -> None:
        key = index.data(KEY_ROLE)
        row = QRectF(option.rect)
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        font = QFont(option.font)
        if key in self._headings:
            heading = QRectF(row.x() + 18, row.y() + 4, row.width() - 18, _HEADING - 4)
            font.setPointSizeF(option.font.pointSizeF() * 0.9)
            painter.setFont(font)
            painter.setPen(QColor(SIDEBAR_MUTED))
            painter.drawText(heading, Qt.AlignmentFlag.AlignVCenter, self._headings[key])
            row.setTop(row.top() + _HEADING)

        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        hovered = bool(option.state & QStyle.StateFlag.State_MouseOver)
        pill = row.adjusted(8, 1, -8, -1)
        if selected or hovered:
            fill = QColor(SIDEBAR_SELECTED)
            if not selected:
                fill.setAlpha(120)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(fill)
            painter.drawRoundedRect(pill, 7, 7)
        ink = QColor("#ffffff" if selected else SIDEBAR_TEXT)

        painter.save()
        painter.translate(pill.x() + 10, pill.center().y() - 8)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.setPen(
            QPen(
                QColor(SIDEBAR_ACCENT) if selected else ink,
                1.4,
                Qt.PenStyle.SolidLine,
                Qt.PenCapStyle.RoundCap,
                Qt.PenJoinStyle.RoundJoin,
            )
        )
        painter.drawPath(glyph(key))
        painter.restore()

        font = QFont(option.font)
        font.setWeight(QFont.Weight.DemiBold if selected else QFont.Weight.Normal)
        painter.setFont(font)
        painter.setPen(ink)
        painter.drawText(
            pill.adjusted(36, 0, -4, 0),
            Qt.AlignmentFlag.AlignVCenter,
            index.data(Qt.ItemDataRole.DisplayRole),
        )
        painter.restore()
