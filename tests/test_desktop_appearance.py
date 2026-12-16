from __future__ import annotations

import pytest
from PySide6.QtCore import QRect, QSize
from PySide6.QtGui import QPalette

from netforensics.desktop.theme import (
    INTEGRITY_BADGES,
    LINK_BADGES,
    SEVERITY_BADGES,
    SIDEBAR_BACKGROUND,
    SIDEBAR_MUTED,
    SIDEBAR_TEXT,
    THEMES,
    build_palette,
)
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


def _contrast(first: str, second: str) -> float:
    """WCAG contrast ratio of two colours."""

    def luminance(color: str) -> float:
        channels = (int(color[i : i + 2], 16) / 255 for i in (1, 3, 5))
        r, g, b = (c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b

    high, low = sorted((luminance(first), luminance(second)), reverse=True)
    return (high + 0.05) / (low + 0.05)


@pytest.mark.parametrize("name", list(THEMES))
def test_theme_text_is_readable(name: str) -> None:
    theme = THEMES[name]
    for background in (theme.window, theme.surface, theme.raised):
        assert _contrast(theme.text, background) >= 4.5
        assert _contrast(theme.muted, background) >= 4.5
    assert _contrast(theme.on_accent, theme.accent) >= 4.5
    # The accent marks focus and draws the chart.
    assert _contrast(theme.accent, theme.surface) >= 3


def test_badges_and_sidebar_are_readable() -> None:
    for badges in (SEVERITY_BADGES, LINK_BADGES, INTEGRITY_BADGES):
        for name, badge in badges.items():
            if badge.text is not None:
                assert _contrast(badge.text, badge.fill) >= 4.5, name
    assert _contrast(SIDEBAR_TEXT, SIDEBAR_BACKGROUND) >= 4.5
    assert _contrast(SIDEBAR_MUTED, SIDEBAR_BACKGROUND) >= 4.5


@pytest.mark.gui
def test_palettes_are_dark_and_light(qapp) -> None:
    window = QPalette.ColorRole.Window
    assert build_palette("dark").color(window).lightness() < 60
    assert build_palette("light").color(window).lightness() > 200
