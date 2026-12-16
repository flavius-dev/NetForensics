"""Handling of values that engines copy out of untrusted traffic."""

from __future__ import annotations

import re
from decimal import Decimal

from netforensics.core.errors import ToolError

MAX_TEXT = 2000
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
# Zeek writes times as JSON numbers: a time soon after 1970 can carry more than
# nine decimals or an exponent.
_EPOCH = re.compile(r"\d{1,10}(?:\.\d{1,18})?(?:[eE]-?\d{1,2})?")


def clean_text(text: str) -> str:
    """Limit the length and make control characters visible."""
    if len(text) > MAX_TEXT:
        text = text[:MAX_TEXT] + "…[truncated]"
    return _CONTROL.sub(lambda match: f"\\x{ord(match[0]):02x}", text)


def epoch_to_ns(text: str) -> int:
    """Convert decimal epoch seconds to the nearest nanosecond without floating point."""
    if _EPOCH.fullmatch(text):
        nanoseconds = int(Decimal(text).scaleb(9).to_integral_value())
        if nanoseconds < 2**63:
            return nanoseconds
    raise ToolError(f"Unexpected timestamp in engine output: {clean_text(text)!r}")
