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


def _line(*points: tuple[float, float]) -> QPainterPath:
    path = QPainterPath(QPointF(*points[0]))
    for point in points[1:]:
        path.lineTo(*point)
    return path


def _box(x: float, y: float, width: float, height: float, radius: float) -> QPainterPath:
    path = QPainterPath()
    path.addRoundedRect(QRectF(x, y, width, height), radius, radius)
    return path


def _oval(x: float, y: float, rx: float, ry: float) -> QPainterPath:
    path = QPainterPath()
    path.addEllipse(QPointF(x, y), rx, ry)
    return path


def _shackle() -> QPainterPath:
    path = QPainterPath(QPointF(5, 7))
    path.lineTo(5, 4.5)
    path.cubicTo(5, 0.5, 11, 0.5, 11, 4.5)
    path.lineTo(11, 7)
    return path


# The parts of each icon, on a 16 x 16 grid.
_GLYPHS: dict[str, tuple[QPainterPath, ...]] = {
    "dashboard": tuple(_box(x, y, 6, 6, 1.5) for x, y in ((1, 1), (9, 1), (1, 9), (9, 9))),
    "cases": (_line((1, 4), (6, 4), (8, 6), (15, 6), (15, 14), (1, 14), (1, 4)),),
    "evidence": (
        _line((3, 1), (10, 1), (13, 4), (13, 15), (3, 15), (3, 1)),
        _line((6, 9), (8, 11), (11, 7)),
    ),
    "packets": tuple(
        part for y in (3, 8, 13) for part in (_line((1, y), (4, y)), _line((7, y), (15, y)))
    ),
    "connections": (
        _oval(3, 8, 2, 2),
        _oval(13, 3, 2, 2),
        _oval(13, 13, 2, 2),
        _line((5, 7), (11, 4)),
        _line((5, 9), (11, 12)),
    ),
    "dns": (_oval(8, 8, 7, 7), _oval(8, 8, 3.2, 7), _line((1, 8), (15, 8))),
    "http": (
        _line((2, 5), (14, 5)),
        _line((11, 2), (14, 5), (11, 8)),
        _line((14, 11), (2, 11)),
        _line((5, 8), (2, 11), (5, 14)),
    ),
    "tls": (_box(3, 7, 10, 8, 1.5), _shackle()),
    "timeline": (
        _line((3, 1), (3, 15)),
        *(part for y in (3, 8, 13) for part in (_oval(3, y, 1.5, 1.5), _line((7, y), (15, y)))),
    ),
    "findings": (
        _line((8, 1), (15, 14), (1, 14), (8, 1)),
        _line((8, 6), (8, 9.5)),
        _line((8, 11.8), (8, 12)),
    ),
    "reports": (
        _line((3, 1), (13, 1), (13, 15), (3, 15), (3, 1)),
        *(_line((6, y), (10, y)) for y in (5, 8, 11)),
    ),
    "audit": (_box(1, 5, 8, 6, 3), _box(7, 5, 8, 6, 3)),
    "settings": tuple(
        part
        for y, x in ((3, 10), (8, 5), (13, 11))
        for part in (_line((1, y), (x - 2, y)), _line((x + 2, y), (15, y)), _oval(x, y, 2, 2))
    ),
}


def glyph(key: str) -> QPainterPath:
    """The line drawing of a section."""
    path = QPainterPath()
    for part in _GLYPHS.get(key, ()):
        path.addPath(part)
    return path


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
