from __future__ import annotations

import pytest

from netforensics.core.engines.values import epoch_to_ns
from netforensics.core.errors import ToolError


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("1700000000", 1_700_000_000_000_000_000),
        ("1700000000.000000001", 1_700_000_000_000_000_001),
        ("77.99504400000001", 77_995_044_000),
        ("77.99504399999999", 77_995_044_000),
        ("0.9999999999", 1_000_000_000),
        ("5e-06", 5_000),
    ],
)
def test_epoch_to_ns(text: str, expected: int) -> None:
    assert epoch_to_ns(text) == expected


@pytest.mark.parametrize(
    "text", ["", "-1.5", "nan", "Infinity", "1,5", " 1.5", "1e99", "9999999999.0"]
)
def test_unusable_timestamp_is_an_error(text: str) -> None:
    with pytest.raises(ToolError):
        epoch_to_ns(text)
