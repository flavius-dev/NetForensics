"""Decide how TShark events relate to Zeek records and connections (pure logic).

Zeek gives no frame numbers, so every link is inferred and states how:

``exact``
    Same endpoints, identical protocol values, same microsecond, one candidate
    on each side. Record pairs only.
``strong``
    Same endpoints, the frame lies within the connection's time span, one
    candidate. Record pairs also need matching values where both have them.
``probabilistic``
    Several candidates (all are kept, none is preferred), or a match only
    within the time tolerance.

No link at all means no match. A record that has a partner at the same
microsecond ignores partners further away in time. Records close in time take
precedence over older records that merely share a long connection.
"""

from __future__ import annotations

import ipaddress
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from itertools import accumulate
from typing import Any

from netforensics.core.errors import OperationCancelled
from netforensics.core.evidence.hashing import CancelCheck, never_cancelled

TOLERANCE_NS = 1_000_000_000
MAX_CANDIDATES = 20

# TShark event type -> Zeek record type describing the same transaction.
RECORD_TYPES = {
    "dns_query": "dns_transaction",
    "dns_response": "dns_transaction",
    "http_request": "http_transaction",
    "tls_client_hello": "tls_session",
}
_VALUE_KEYS = {
    "dns_transaction": ("txid", "name"),
    "http_transaction": ("method", "uri"),
    "tls_session": ("server_name",),
}


@dataclass(frozen=True, slots=True)
class Item:
    """A TShark event or a Zeek record, reduced to what matching needs."""

    event_id: str
    event_type: str
    ts_ns: int
    src_ip: str | None
    src_port: int | None
    dst_ip: str | None
    dst_port: int | None
    values: Mapping[str, Any] = field(default_factory=dict)
    connection_id: int | None = None


@dataclass(frozen=True, slots=True)
class Span:
    """A Zeek connection."""

    connection_id: int
    start_ns: int
    end_ns: int
    src_ip: str | None
    src_port: int | None
    dst_ip: str | None
    dst_port: int | None


@dataclass(frozen=True, slots=True)
class Link:
    tshark_event_id: str
    zeek_event_id: str | None
    connection_id: int | None
    method: str
    criteria: str
    delta_ns: int
    candidates: int


def _address(text: str) -> str:
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text


def _endpoints(item: Item | Span) -> tuple[tuple[str, int], ...] | None:
    """Direction-independent key; ``None`` without both addresses."""
    if item.src_ip is None or item.dst_ip is None:
        return None
    return tuple(
        sorted(
            (
                (_address(item.src_ip), -1 if item.src_port is None else item.src_port),
                (_address(item.dst_ip), -1 if item.dst_port is None else item.dst_port),
            )
        )
    )


def _same_microsecond(a_ns: int, b_ns: int) -> bool:
    # Zeek keeps microseconds and may round the last one.
    return abs(a_ns // 1000 - b_ns // 1000) <= 1


class _Index:
    """Intervals of one endpoint pair, searchable by time."""

    def __init__(self, spans: list[Span]) -> None:
        self.spans = sorted(spans, key=lambda s: (s.start_ns, s.connection_id))
        self.starts = [s.start_ns for s in self.spans]
        self.latest_end = list(accumulate((s.end_ns for s in self.spans), max))

    def near(self, ts_ns: int, slack_ns: int) -> Iterable[Span]:
        i = bisect_right(self.starts, ts_ns + slack_ns) - 1
        while i >= 0 and self.latest_end[i] >= ts_ns - slack_ns:
            if self.spans[i].end_ns >= ts_ns - slack_ns:
                yield self.spans[i]
            i -= 1


def _within(ts_ns: int, span: Span) -> bool:
    return span.start_ns - 1000 <= ts_ns <= span.end_ns + 1000


def _compare_values(tshark: Item, zeek: Item) -> list[str] | None:
    """Names of the equal values; ``None`` if any value contradicts."""
    equal = []
    for key in _VALUE_KEYS[zeek.event_type]:
        mine, theirs = tshark.values.get(key), zeek.values.get(key)
        if mine is None or theirs is None:
            continue
        if key == "name":
            mine, theirs = str(mine).lower().rstrip("."), str(theirs).lower().rstrip(".")
        if mine != theirs:
            return None
        equal.append(key)
    return equal


@dataclass(frozen=True, slots=True)
class _Candidate:
    tshark: Item
    zeek: Item
    same_time: bool
    within: bool
    equal: tuple[str, ...]


def _end(record: Item, spans: dict[int, Span]) -> int:
    span = spans.get(record.connection_id)
    return record.ts_ns if span is None else span.end_ns


def _candidate(event: Item, record: Item, spans: dict[int, Span]) -> _Candidate | None:
    equal = _compare_values(event, record)
    if equal is None:
        return None
    span = spans.get(record.connection_id)
    same_time = _same_microsecond(event.ts_ns, record.ts_ns)
    within = span is not None and _within(event.ts_ns, span)
    if not (same_time or within or abs(event.ts_ns - record.ts_ns) <= TOLERANCE_NS):
        return None
    return _Candidate(event, record, same_time, within, tuple(equal))


def _record_links(
    tshark: list[Item],
    records: list[Item],
    spans: dict[int, Span],
    is_cancelled: CancelCheck,
) -> list[Link]:
    by_key: dict[Any, list[Item]] = defaultdict(list)
    for record in records:
        if (key := _endpoints(record)) is not None:
            by_key[record.event_type, key].append(record)
    for bucket in by_key.values():
        bucket.sort(key=lambda r: r.ts_ns)
    times = {key: [r.ts_ns for r in bucket] for key, bucket in by_key.items()}
    # Latest connection end among the records up to each position.
    reach = {
        key: list(accumulate((_end(r, spans) for r in bucket), max))
        for key, bucket in by_key.items()
    }

    found: list[_Candidate] = []
    for number, event in enumerate(tshark):
        if number % 1000 == 0 and is_cancelled():
            raise OperationCancelled("Correlation cancelled.")
        wanted = RECORD_TYPES.get(event.event_type)
        key = _endpoints(event)
        if wanted is None or key is None or (wanted, key) not in by_key:
            continue
        bucket, starts = by_key[wanted, key], times[wanted, key]
        first = bisect_left(starts, event.ts_ns - TOLERANCE_NS)
        last = bisect_right(starts, event.ts_ns + TOLERANCE_NS)
        mine = [c for r in bucket[first:last] if (c := _candidate(event, r, spans))]
        if not mine:
            # Nothing close in time: look at older records whose connection is still open.
            i = first - 1
            while i >= 0 and reach[wanted, key][i] >= event.ts_ns - 1000:
                if c := _candidate(event, bucket[i], spans):
                    mine.append(c)
                i -= 1
        if any(c.same_time for c in mine):
            mine = [c for c in mine if c.same_time]
        found.extend(mine)

    timed_records = {c.zeek.event_id for c in found if c.same_time}
    found = [c for c in found if c.same_time or c.zeek.event_id not in timed_records]
    per_event = Counter(c.tshark.event_id for c in found)
    per_record = Counter(c.zeek.event_id for c in found)

    links: list[Link] = []
    kept: Counter[str] = Counter()
    for c in found:
        candidates = max(per_event[c.tshark.event_id], per_record[c.zeek.event_id])
        required = _VALUE_KEYS[c.zeek.event_type]
        if candidates == 1 and c.same_time and len(c.equal) == len(required):
            method = "exact"
        elif candidates == 1 and (c.within or c.same_time):
            method = "strong"
        else:
            method = "probabilistic"
        kept[c.tshark.event_id] += 1
        if kept[c.tshark.event_id] > MAX_CANDIDATES:
            continue
        criteria = ["endpoints", *c.equal]
        criteria.append(
            "same microsecond" if c.same_time else "within connection" if c.within else "close time"
        )
        links.append(
            Link(
                c.tshark.event_id,
                c.zeek.event_id,
                None,
                method,
                ", ".join(criteria),
                c.tshark.ts_ns - c.zeek.ts_ns,
                candidates,
            )
        )
    return links


def _connection_links(
    tshark: list[Item], spans: Iterable[Span], is_cancelled: CancelCheck
) -> list[Link]:
    grouped: dict[Any, list[Span]] = defaultdict(list)
    for span in spans:
        if (key := _endpoints(span)) is not None:
            grouped[key].append(span)
    indexes = {key: _Index(bucket) for key, bucket in grouped.items()}

    links: list[Link] = []
    for number, event in enumerate(tshark):
        if number % 1000 == 0 and is_cancelled():
            raise OperationCancelled("Correlation cancelled.")
        index = indexes.get(_endpoints(event))
        if index is None:
            continue
        near = list(index.near(event.ts_ns, TOLERANCE_NS))
        inside = [s for s in near if _within(event.ts_ns, s)]
        chosen = inside or near
        for span in chosen[:MAX_CANDIDATES]:
            method = "strong" if inside and len(chosen) == 1 else "probabilistic"
            links.append(
                Link(
                    event.event_id,
                    None,
                    span.connection_id,
                    method,
                    f"endpoints, {'within connection' if inside else 'close time'}",
                    event.ts_ns - span.start_ns,
                    len(chosen),
                )
            )
    return links


def match(
    tshark: list[Item],
    records: list[Item],
    spans: list[Span],
    is_cancelled: CancelCheck = never_cancelled,
) -> list[Link]:
    by_id = {span.connection_id: span for span in spans}
    return _record_links(tshark, records, by_id, is_cancelled) + _connection_links(
        tshark, spans, is_cancelled
    )
