"""Handling of values that engines copy out of untrusted traffic."""

from __future__ import annotations

import re

from netforensics.core.errors import ToolError

MAX_TEXT = 2000
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
_EPOCH = re.compile(r"(\d{1,10})(?:\.(\d{1,9}))?")


def clean_text(text: str) -> str:
    """Limit the length and make control characters visible."""
    if len(text) > MAX_TEXT:
        text = text[:MAX_TEXT] + "…[truncated]"
    return _CONTROL.sub(lambda match: f"\\x{ord(match[0]):02x}", text)


def epoch_to_ns(text: str) -> int:
    """Convert decimal epoch seconds to nanoseconds without floating point."""
    match = _EPOCH.fullmatch(text)
    if not match:
        raise ToolError(f"Unexpected timestamp in engine output: {clean_text(text)!r}")
    seconds, fraction = match[1], (match[2] or "").ljust(9, "0")
    return int(seconds) * 1_000_000_000 + int(fraction)
