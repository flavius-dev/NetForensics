"""Turn what the analyst typed into filter values, or explain what is wrong."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime

from netforensics.core.errors import ValidationError

_TIME = re.compile(r"(\d{4}-\d\d-\d\d(?:[ T]\d\d:\d\d(?::\d\d)?)?)(?:\.(\d{1,9}))?")
_FIELDS = frozenset(
    ("ip", "port", "protocol", "service", "state", "frame", "start", "end", "search")
)


def parse_utc(text: str) -> int | None:
    """``YYYY-MM-DD[ HH:MM[:SS[.fraction]]]`` in UTC to nanoseconds; blank is None."""
    text = text.strip()
    if not text:
        return None
    error = ValidationError(f"Use UTC time as YYYY-MM-DD HH:MM:SS, not {text!r}.")
    match = _TIME.fullmatch(text)
    if not match:
        raise error
    try:
        moment = datetime.fromisoformat(match[1]).replace(tzinfo=UTC)
    except ValueError as exc:
        raise error from exc
    seconds = int((moment - datetime(1970, 1, 1, tzinfo=UTC)).total_seconds())
    return seconds * 1_000_000_000 + int((match[2] or "").ljust(9, "0"))


def parse_address(text: str) -> str | None:
    text = text.strip()
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError as exc:
        raise ValidationError(f"Not an IP address: {text!r}") from exc


def _parse_number(text: str, what: str, low: int, high: int) -> int | None:
    text = text.strip()
    if not text:
        return None
    if not (text.isascii() and text.isdigit() and low <= int(text) <= high):
        raise ValidationError(f"Not a valid {what}: {text!r}")
    return int(text)


@dataclass(frozen=True, slots=True)
class RecordFilter:
    """Conditions on packets, connections or protocol rows; ``None`` matches all."""

    ip: str | None = None
    """Source or destination."""
    port: int | None = None
    """Source or destination."""
    protocol: str | None = None
    service: str | None = None
    state: str | None = None
    frame: int | None = None
    start_ns: int | None = None
    end_ns: int | None = None
    search: str | None = None
    # Set by navigation, never typed.
    ids: tuple[int, ...] | None = None
    """Connection IDs."""
    frames: tuple[int, ...] | None = None
    endpoints: tuple[str, int | None, str, int | None, int, int] | None = None
    """``(ip, port, ip, port, start_ns, end_ns)``, either direction."""
    finding_id: str | None = None

    def restricted_to(self, other: RecordFilter) -> RecordFilter:
        """These typed conditions, within the records navigation selected."""
        return replace(
            self,
            ids=other.ids,
            frames=other.frames,
            endpoints=other.endpoints,
            finding_id=other.finding_id,
        )

    @property
    def empty(self) -> bool:
        return self == RecordFilter()


def parse_filter(text: Mapping[str, str]) -> RecordFilter:
    """Build a filter from ``{field: typed text}``; unknown fields are not allowed."""

    def get(key: str) -> str:
        return text.get(key, "")

    if unknown := set(text) - _FIELDS:
        raise ValueError(f"unknown filter fields: {unknown}")
    return RecordFilter(
        ip=parse_address(get("ip")),
        port=_parse_number(get("port"), "port", 0, 65535),
        protocol=get("protocol").strip() or None,
        service=get("service").strip() or None,
        state=get("state").strip() or None,
        frame=_parse_number(get("frame"), "frame number", 1, 2**62),
        start_ns=parse_utc(get("start")),
        end_ns=parse_utc(get("end")),
        search=get("search").strip() or None,
    )
