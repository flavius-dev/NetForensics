"""Initial window placement that respects the usable screen area.

All values are Qt logical pixels, so high-DPI scaling is already accounted for
by the ``available`` rectangle (``QScreen.availableGeometry()``).
"""

from __future__ import annotations

from PySide6.QtCore import QRect, QSize

PREFERRED_SIZE = QSize(1280, 800)
MINIMUM_SIZE = QSize(960, 600)

# Room for the native frame, which is not part of the client-area size and is
# not yet known before the window is shown.
FRAME_SIDE = 8
FRAME_TOP = 32
FRAME_BOTTOM = 8


def initial_window_geometry(available: QRect) -> tuple[QRect, QSize]:
    """Return the client-area rectangle and minimum size for the main window.

    The window is shrunk as needed so that it fits, frame included, and is
    centered inside ``available``.
    """
    max_client = QSize(
        available.width() - 2 * FRAME_SIDE,
        available.height() - FRAME_TOP - FRAME_BOTTOM,
    )
    size = PREFERRED_SIZE.boundedTo(max_client)
    minimum = MINIMUM_SIZE.boundedTo(max_client)

    frame_width = size.width() + 2 * FRAME_SIDE
    frame_height = size.height() + FRAME_TOP + FRAME_BOTTOM
    left = available.x() + (available.width() - frame_width) // 2 + FRAME_SIDE
    top = available.y() + (available.height() - frame_height) // 2 + FRAME_TOP
    return QRect(left, top, size.width(), size.height()), minimum
