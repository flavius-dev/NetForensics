from __future__ import annotations

import pytest
from PySide6.QtCore import QRect, QSize
from PySide6.QtGui import QPalette

from netforensics.desktop.theme import light_palette
from netforensics.desktop.windows.geometry import (
    FRAME_BOTTOM,
    FRAME_SIDE,
    FRAME_TOP,
    MINIMUM_SIZE,
    PREFERRED_SIZE,
    initial_window_geometry,
)


@pytest.mark.parametrize(
    "available",
    [
        QRect(0, 0, 1920, 1032),  # 1080p at 100 %
        QRect(0, 0, 1280, 680),  # 1080p at 150 %
        QRect(0, 0, 960, 492),  # 1080p at 200 %: below the usual minimum
        QRect(-1920, 40, 1920, 1000),  # secondary screen with an offset origin
    ],
)
def test_window_frame_fits_available_area(available: QRect) -> None:
    geometry, minimum = initial_window_geometry(available)
    frame = geometry.adjusted(-FRAME_SIDE, -FRAME_TOP, FRAME_SIDE, FRAME_BOTTOM)

    assert available.contains(frame)
    assert minimum.width() <= geometry.width()
    assert minimum.height() <= geometry.height()
    assert abs(frame.center().x() - available.center().x()) <= 1
    assert abs(frame.center().y() - available.center().y()) <= 1


def test_large_screen_keeps_preferred_size() -> None:
    geometry, minimum = initial_window_geometry(QRect(0, 0, 2560, 1400))
    assert geometry.size() == QSize(PREFERRED_SIZE)
    assert minimum == QSize(MINIMUM_SIZE)


@pytest.mark.gui
def test_palette_is_light(qapp) -> None:
    palette = light_palette()
    for role in (QPalette.ColorRole.Window, QPalette.ColorRole.Base, QPalette.ColorRole.Button):
        assert palette.color(role).lightness() > 200
    for role in (QPalette.ColorRole.WindowText, QPalette.ColorRole.ButtonText):
        assert palette.color(role).lightness() < 80
