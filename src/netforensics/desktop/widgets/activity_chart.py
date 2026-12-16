"""Packets over time, with a lane under the plot for the findings.

One series, so no legend. Each finding spans its first to last record and is
labelled with its rule, so severity is never told by colour alone. The same data
is available as tables in Timeline and Detection Findings.
"""

from __future__ import annotations

import html

from PySide6.QtCore import QEvent, QPointF, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QMouseEvent, QPainter, QPainterPath, QPalette
from PySide6.QtWidgets import QToolTip, QWidget

from netforensics.core.activity import Activity
from netforensics.core.formatting import time_text
from netforensics.desktop.theme import SEVERITY_BADGES
from netforensics.storage.repositories.finding_repository import Finding

_LEFT = 56
_RIGHT = 12
_TOP = 18
_AXIS = 22
_LANE_ROW = 20
_LANE_ROWS = 6


class ActivityChart(QWidget):
    finding_clicked = Signal(object)
    """A ``Finding``."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._activity: Activity | None = None
        self._findings: list[Finding] = []
        self._bars: list[tuple[QRectF, str]] = []
        self._marks: list[tuple[QRectF, Finding]] = []
        self.setMouseTracking(True)
        self.setMinimumHeight(200)

    def sizeHint(self) -> QSize:
        return QSize(600, 320)

    def set_activity(self, activity: Activity | None, findings: list[Finding]) -> None:
        self._activity = activity
        self._findings = [f for f in findings if f.ts_first_ns is not None]
        self.setAccessibleDescription(
            ""
            if activity is None
            else f"{sum(activity.counts)} packets over time, {len(self._findings)} findings."
        )
        self.update()

    def _plot(self) -> QRectF:
        lane = min(len(self._findings), _LANE_ROWS) * _LANE_ROW
        if len(self._findings) > _LANE_ROWS:
            lane += _LANE_ROW
        height = self.height() - _TOP - _AXIS - lane - 4
        return QRectF(_LEFT, _TOP, self.width() - _LEFT - _RIGHT, max(height, 40))

    def paintEvent(self, _event: QEvent) -> None:
        self._bars, self._marks = [], []
        activity = self._activity
        if activity is None or not activity.counts:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        palette = self.palette()
        muted = palette.color(QPalette.ColorRole.PlaceholderText)
        grid = palette.color(QPalette.ColorRole.Mid)
        plot = self._plot()
        peak = max(activity.counts)

        for value in (peak, peak // 2):
            y = plot.bottom() - plot.height() * value / peak
            painter.setPen(grid)
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            painter.setPen(muted)
            painter.drawText(
                QRectF(0, y - 9, _LEFT - 8, 18),
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                f"{value:,}",
            )

        slot = plot.width() / len(activity.counts)
        width = max(slot - 2, 1.0)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(palette.color(QPalette.ColorRole.Highlight))
        for index, count in enumerate(activity.counts):
            x = plot.left() + index * slot
            start = activity.start_ns + index * activity.bin_ns
            tip = f"{time_text(start)} UTC\n{count:,} packets in {_span(activity.bin_ns)}"
            self._bars.append((QRectF(x, plot.top(), slot, plot.height()), tip))
            if not count:
                continue
            height = max(plot.height() * count / peak, 2.0)
            radius = min(4.0, width / 2, height / 2)
            bar = QPainterPath()
            bar.setFillRule(Qt.FillRule.WindingFill)
            bar.addRoundedRect(QRectF(x, plot.bottom() - height, width, height), radius, radius)
            # Square where it meets the baseline.
            bar.addRect(QRectF(x, plot.bottom() - radius, width, radius))
            painter.drawPath(bar.simplified())

        painter.setPen(muted)
        painter.drawLine(plot.bottomLeft(), plot.bottomRight())
        labels = QRectF(plot.left(), plot.bottom() + 2, plot.width(), _AXIS - 2)
        end = activity.start_ns + activity.bin_ns * len(activity.counts)
        painter.drawText(labels, Qt.AlignmentFlag.AlignLeft, time_text(activity.start_ns)[:19])
        painter.drawText(labels, Qt.AlignmentFlag.AlignRight, f"{time_text(end)[:19]} UTC")
        self._paint_findings(painter, plot, end)

    def _paint_findings(self, painter: QPainter, plot: QRectF, end_ns: int) -> None:
        activity = self._activity
        span = max(end_ns - activity.start_ns, 1)
        top = plot.bottom() + _AXIS

        def x_of(ns: int) -> float:
            share = min(max((ns - activity.start_ns) / span, 0.0), 1.0)
            return plot.left() + plot.width() * share

        text = self.palette().color(QPalette.ColorRole.Text)
        for row, finding in enumerate(self._findings[:_LANE_ROWS]):
            y = top + row * _LANE_ROW
            left = x_of(finding.ts_first_ns)
            right = max(x_of(finding.ts_last_ns or finding.ts_first_ns), left + 8)
            left = min(left, plot.right() - 8)
            right = min(right, plot.right())
            label = f"{finding.rule_id}  {finding.severity}"
            width = painter.fontMetrics().horizontalAdvance(label) + 2
            badge = SEVERITY_BADGES[finding.severity]
            mark = QRectF(left, y + 5, right - left, 10)
            ink = text
            if right + 8 + width <= plot.right():
                label_box = QRectF(right + 8, y, width, _LANE_ROW)
            elif left - 8 - width >= 0:
                label_box = QRectF(left - 8 - width, y, width, _LANE_ROW)
            else:
                # No room on either side of a long span: the label goes inside it.
                mark = QRectF(left, y + 2, right - left, _LANE_ROW - 3)
                label_box = QRectF(left + 8, mark.top(), width, mark.height())
                ink = QColor(badge.text)

            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(badge.fill))
            painter.drawRoundedRect(mark, 4, 4)
            painter.setPen(ink)
            painter.drawText(label_box, Qt.AlignmentFlag.AlignVCenter, label)
            hit = mark.adjusted(-4, -5, 4, 5).united(label_box)
            self._marks.append((hit, finding))

        hidden = len(self._findings) - _LANE_ROWS
        if hidden > 0:
            painter.setPen(self.palette().color(QPalette.ColorRole.PlaceholderText))
            painter.drawText(
                QRectF(plot.left(), top + _LANE_ROWS * _LANE_ROW, plot.width(), _LANE_ROW),
                Qt.AlignmentFlag.AlignVCenter,
                f"{hidden:,} more in Detection Findings",
            )

    def finding_at(self, position: QPointF) -> Finding | None:
        return next((f for area, f in self._marks if area.contains(position)), None)

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        position = event.position()
        finding = self.finding_at(position)
        self.setCursor(Qt.CursorShape.PointingHandCursor if finding else Qt.CursorShape.ArrowCursor)
        if finding:
            tip = f"{finding.rule_id}: {finding.title}\nClick to open"
        else:
            tip = next((t for area, t in self._bars if area.contains(position)), "")
        if tip:
            # Escaped, because a title may carry names taken from a capture.
            markup = html.escape(tip).replace("\n", "<br>")
            QToolTip.showText(event.globalPosition().toPoint(), f"<qt>{markup}</qt>", self)
        else:
            QToolTip.hideText()

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if finding := self.finding_at(event.position()):
            self.finding_clicked.emit(finding)


def _span(ns: int) -> str:
    seconds = ns / 1_000_000_000
    if seconds >= 3600:
        return f"{seconds / 3600:.1f} h"
    if seconds >= 60:
        return f"{seconds / 60:.1f} min"
    if seconds >= 1:
        return f"{seconds:.1f} s"
    return f"{seconds * 1000:.0f} ms"
