"""Text forms of values that the UI and the reports show the same way."""

from __future__ import annotations

from datetime import UTC, datetime


def time_text(ts_ns: int) -> str:
    seconds, nanos = divmod(ts_ns, 1_000_000_000)
    try:
        moment = datetime.fromtimestamp(seconds, UTC)
    except (OverflowError, OSError, ValueError):
        return str(ts_ns)
    return f"{moment:%Y-%m-%d %H:%M:%S}.{nanos:09d}"


def endpoint_text(address: str | None, port: int | None) -> str:
    if address is None:
        return ""
    if port is None:
        return address
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
