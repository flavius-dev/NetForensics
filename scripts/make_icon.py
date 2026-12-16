"""Draw the application icon and the check marks of the two themes.

The icon is original work: a lens over three linked hosts, one of them marked.

    .\\.venv\\Scripts\\python.exe scripts\\make_icon.py
"""

from __future__ import annotations

import itertools
import struct
import sys
from pathlib import Path

from PySide6.QtCore import QBuffer, QIODevice, QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QGuiApplication, QImage, QPainter, QPen

from netforensics.desktop.theme import THEMES

SIZES = (16, 24, 32, 48, 64, 128, 256)
TARGET = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "netforensics"
    / "desktop"
    / "resources"
    / "netforensics.ico"
)

_BACKGROUND = QColor("#10202e")
_LENS = QColor("#5ec8d8")
_LINK = QColor("#9fb3c8")
_HOST = QColor("#ffffff")
_MARKED = QColor("#ffb020")


def _pen(color: QColor, width: float) -> QPen:
    return QPen(color, width, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)


def draw(size: int) -> QImage:
    """Coordinates are on a 256 grid; small sizes get heavier strokes and no links."""
    image = QImage(size, size, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.scale(size / 256, size / 256)
    small = size <= 24

    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(_BACKGROUND)
    painter.drawRoundedRect(QRectF(4, 4, 248, 248), 52, 52)

    centre, radius = QPointF(112, 112), 72.0
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.setPen(_pen(_LENS, 26 if small else 18))
    painter.drawEllipse(centre, radius, radius)
    painter.setPen(_pen(_LENS, 38 if small else 30))
    painter.drawLine(QPointF(168, 168), QPointF(210, 210))

    hosts = (QPointF(80, 130), QPointF(110, 76), QPointF(146, 128))
    if not small:
        painter.setPen(_pen(_LINK, 8))
        for start, end in itertools.pairwise(hosts):
            painter.drawLine(start, end)
    painter.setPen(Qt.PenStyle.NoPen)
    if small:
        painter.setBrush(_MARKED)
        painter.drawEllipse(centre, 30, 30)
    else:
        for host, color, host_radius in zip(
            hosts, (_HOST, _HOST, _MARKED), (15, 15, 21), strict=True
        ):
            painter.setBrush(color)
            painter.drawEllipse(host, host_radius, host_radius)
    painter.end()
    return image


def _png(image: QImage) -> bytes:
    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    image.save(buffer, "PNG")
    return bytes(buffer.data().data())


def ico_bytes() -> bytes:
    """An ICO file whose entries are PNG images (supported since Windows Vista)."""
    images = [_png(draw(size)) for size in SIZES]
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = len(header) + 16 * len(images)
    directory = b""
    for size, data in zip(SIZES, images, strict=True):
        side = size % 256  # 0 stands for 256
        directory += struct.pack("<BBBBHHII", side, side, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    return header + directory + b"".join(images)


def check_mark(color: str) -> QImage:
    """The tick inside a checked box, in the colour that reads on the accent."""
    image = QImage(28, 28, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(_pen(QColor(color), 4))
    painter.drawPolyline([QPointF(6, 15), QPointF(12, 21), QPointF(22, 8)])
    painter.end()
    return image


def main() -> None:
    app = QGuiApplication.instance() or QGuiApplication(sys.argv[:1])
    TARGET.parent.mkdir(parents=True, exist_ok=True)
    TARGET.write_bytes(ico_bytes())
    for name, theme in THEMES.items():
        check_mark(theme.on_accent).save(str(TARGET.with_name(f"check-{name}.png")))
    if preview := sys.argv[1:2]:
        sheet = QImage(560, 280, QImage.Format.Format_ARGB32_Premultiplied)
        sheet.fill(QColor("#e8edf2"))
        painter = QPainter(sheet)
        painter.drawImage(12, 12, draw(256))
        left = 290
        for size in (64, 48, 32, 24, 16):
            painter.drawImage(left, 20, draw(size))
            left += size + 12
        painter.end()
        sheet.save(preview[0])
    print(f"Wrote {TARGET}")
    del app


if __name__ == "__main__":
    main()
