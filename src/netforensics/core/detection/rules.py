"""The initial rules NET-001 … NET-005 (pure functions, no storage)."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Sequence
from itertools import pairwise
from statistics import median
from typing import Any

from netforensics.config.detection import (
    DetectionThresholds,
    DnsActivity,
    Periodicity,
    PortScan,
    RepeatedAttempts,
    Volume,
)
from netforensics.core.detection.model import Conn, Detection, DnsQuery, Rule
from netforensics.core.errors import OperationCancelled
from netforensics.core.evidence.hashing import CancelCheck, never_cancelled
from netforensics.storage.repositories.timeline_repository import FAILED_STATES

_NS = 1_000_000_000
_SAME_LOOKUP_NS = _NS
_REVERSE_ZONES = (".in-addr.arpa", ".ip6.arpa")

NET_001 = Rule(
    "NET-001",
    "1",
    "Repeated failed connection attempts",
    "Many failed TCP attempts from one source to the same address and port.",
    "low",
    0.6,
    "A stopped service, a firewall or a client that retries produces the same pattern. "
    "Only TCP is examined; retransmissions within one connection count once.",
    "connections",
)
NET_002 = Rule(
    "NET-002",
    "1",
    "Port scan indicator",
    "One source tries many ports on a host, or one port on many hosts, mostly without success.",
    "medium",
    0.6,
    "Monitoring, inventory and vulnerability management tools scan on purpose. Only TCP is "
    "examined; slow scans spread beyond the time window are not seen.",
    "connections",
)
NET_003 = Rule(
    "NET-003",
    "2",
    "Unusual DNS query activity",
    "Very frequent lookups, many subdomains of one domain or very long labels.",
    "low",
    0.4,
    "Content delivery networks, security products and busy resolvers do this legitimately. "
    "The domain is taken as the last two labels, which is wrong for suffixes such as co.uk. "
    "For the rate, one name asked with different record types within a second counts once, "
    "and .local (multicast) names are not counted.",
    "dns",
)
NET_004 = Rule(
    "NET-004",
    "1",
    "Periodic connection pattern",
    "Connections from one source to one service at nearly equal intervals.",
    "low",
    0.4,
    "Update checks, time synchronization, monitoring and heartbeats are periodic. Zeek merges "
    "closely spaced UDP packets into one connection, which can hide short UDP periods.",
    "connections",
)
NET_005 = Rule(
    "NET-005",
    "1",
    "Unusual connection volume",
    "Very many connections in a short time, or much data sent to one destination.",
    "informational",
    0.3,
    "Backups, uploads and busy servers or proxies exceed these limits legitimately. Limits are "
    "absolute, not compared with a baseline; byte counts are those estimated by Zeek.",
    "connections",
)


def _failed(conn: Conn) -> bool:
    return conn.protocol == "tcp" and conn.conn_state in FAILED_STATES


def _grouped(
    records: Iterable[Any], key: Callable[[Any], Any], is_cancelled: CancelCheck
) -> Iterator[tuple[Any, list[Any]]]:
    groups: dict[Any, list[Any]] = defaultdict(list)
    for record in records:
        if (value := key(record)) is not None:
            groups[value].append(record)
    for value in sorted(groups, key=repr):
        if is_cancelled():
            raise OperationCancelled("Detection cancelled.")
        yield value, sorted(groups[value], key=lambda r: (r.ts_ns, _ref(r)))


def _ref(record: Conn | DnsQuery) -> str | int:
    return record.connection_id if isinstance(record, Conn) else record.event_id


def _sliding(
    records: Sequence[Any],
    window_s: int,
    threshold: int,
    distinct: Callable[[Any], Any] = _ref,
    counted: Callable[[Any], bool] = lambda _record: True,
    min_ratio: float = 0.0,
) -> tuple[list[Any], int, int]:
    """Counted records in any window that reaches the threshold.

    A window qualifies when the counted records cover at least ``threshold``
    distinct values, and those are at least ``min_ratio`` of all distinct values
    in it. Returns ``(records, highest distinct count, separate episodes)``.
    """
    ranges: list[list[int]] = []
    seen: Counter[Any] = Counter()
    matching: Counter[Any] = Counter()
    left = peak = 0
    for right, record in enumerate(records):
        seen[distinct(record)] += 1
        if counted(record):
            matching[distinct(record)] += 1
        while record.ts_ns - records[left].ts_ns > window_s * _NS:
            old = records[left]
            for counter in (seen, matching) if counted(old) else (seen,):
                counter[distinct(old)] -= 1
                if not counter[distinct(old)]:
                    del counter[distinct(old)]
            left += 1
        if len(matching) >= threshold and len(matching) >= min_ratio * len(seen):
            peak = max(peak, len(matching))
            if ranges and left <= ranges[-1][1]:
                ranges[-1][1] = right
            else:
                ranges.append([left, right])
    selected = [r for first, last in ranges for r in records[first : last + 1] if counted(r)]
    return selected, peak, len(ranges)


def _detection(subject: str, title: str, explanation: str, records: Sequence[Any], **more: Any):
    return Detection(
        subject,
        title,
        explanation,
        records[0].ts_ns,
        records[-1].ts_ns,
        tuple(_ref(r) for r in records),
        **more,
    )


def repeated_attempts(
    connections: Sequence[Conn], limits: RepeatedAttempts, is_cancelled: CancelCheck
) -> Iterator[Detection]:
    key = lambda c: (c.src_ip, c.dst_ip, c.dst_port) if _failed(c) else None  # noqa: E731
    for (src, dst, port), group in _grouped(connections, key, is_cancelled):
        hits, peak, episodes = _sliding(group, limits.window_s, limits.min_attempts)
        if hits:
            yield _detection(
                f"{src}>{dst}:{port}",
                f"{src} repeatedly failed to connect to {dst}:{port}",
                f"Up to {peak} failed TCP attempts within {limits.window_s} s (threshold "
                f"{limits.min_attempts}); {len(hits)} attempts in {episodes} episode(s).",
                hits,
                src_ip=src,
                dst_ip=dst,
                protocol="tcp",
                observed={"peak": peak, "attempts": len(hits), "episodes": episodes},
            )


def port_scan(
    connections: Sequence[Conn], limits: PortScan, is_cancelled: CancelCheck
) -> Iterator[Detection]:
    tcp = [c for c in connections if c.protocol == "tcp" and c.dst_port is not None]
    variants = (
        ("ports", lambda c: (c.src_ip, c.dst_ip), lambda c: c.dst_port, limits.min_ports),
        ("hosts", lambda c: (c.src_ip, c.dst_port), lambda c: c.dst_ip, limits.min_hosts),
    )
    for what, key, distinct, threshold in variants:
        for (src, target), group in _grouped(tcp, key, is_cancelled):
            hits, peak, episodes = _sliding(
                group,
                limits.window_s,
                threshold,
                distinct,
                _failed,
                limits.min_failed_ratio,
            )
            if not hits:
                continue
            where = f"on {target}" if what == "ports" else f"on port {target}"
            yield _detection(
                f"{what}:{src}>{target}",
                f"{src} tried many {what} {where}",
                f"Up to {peak} distinct {what} with a failed attempt within {limits.window_s} s "
                f"(threshold {threshold}), at least {limits.min_failed_ratio:.0%} of the {what} "
                f"tried in that time; {len(hits)} failed attempts in {episodes} episode(s). "
                "Successful connections are not listed.",
                hits,
                src_ip=src,
                dst_ip=target if what == "ports" else None,
                protocol="tcp",
                observed={"peak": peak, "failed": len(hits)},
            )


def _labels(name: str) -> list[str]:
    return name.lower().rstrip(".").split(".")


def _lookups(queries: Sequence[DnsQuery]) -> dict[str, list[DnsQuery]]:
    """Group the queries a client sends for one lookup, keyed by the first one.

    Browsers ask for the address and HTTPS records of a name at once. Queries for
    the same name with *different* types within a second are one lookup; asking
    the same type again is another. Multicast names never reach a DNS server.
    """
    lookups: dict[str, list[DnsQuery]] = {}
    current: dict[str, list[DnsQuery]] = {}
    for query in queries:
        name = query.name.lower().rstrip(".")
        if name.endswith(".local"):
            continue
        members = current.get(name)
        if (
            members
            and query.ts_ns - members[0].ts_ns <= _SAME_LOOKUP_NS
            and query.qtype not in {m.qtype for m in members}
        ):
            members.append(query)
        else:
            current[name] = lookups[query.event_id] = [query]
    return lookups


def dns_activity(
    queries: Sequence[DnsQuery], limits: DnsActivity, is_cancelled: CancelCheck
) -> Iterator[Detection]:
    def detection(subject: str, title: str, explanation: str, hits: list, src: str, **observed):
        return _detection(
            subject,
            title,
            explanation,
            hits,
            src_ip=src,
            protocol="dns",
            observed=observed,
        )

    for src, group in _grouped(queries, lambda q: q.src_ip, is_cancelled):
        lookups = _lookups(group)
        first = [members[0] for members in lookups.values()]
        counted, peak, episodes = _sliding(first, limits.window_s, limits.min_queries)
        if counted:
            yield detection(
                f"rate:{src}",
                f"{src} sent DNS queries at a high rate",
                f"Up to {peak} lookups within {limits.window_s} s (threshold "
                f"{limits.min_queries}); {episodes} episode(s).",
                sorted(
                    (m for q in counted for m in lookups[q.event_id]),
                    key=lambda q: (q.ts_ns, q.event_id),
                ),
                src,
                peak=peak,
            )
        forward = [q for q in group if not q.name.lower().rstrip(".").endswith(_REVERSE_ZONES)]
        long = [q for q in forward if max(map(len, _labels(q.name))) > limits.max_label_length]
        if long:
            longest = max(len(label) for q in long for label in _labels(q.name))
            yield detection(
                f"label:{src}",
                f"{src} queried names with very long labels",
                f"{len(long)} queries had a label longer than {limits.max_label_length} "
                f"characters; the longest had {longest}.",
                long,
                src,
                queries=len(long),
                longest=longest,
            )

    def parent(q: DnsQuery) -> tuple[str, str] | None:
        labels = _labels(q.name)
        if len(labels) < 3 or q.name.lower().rstrip(".").endswith(_REVERSE_ZONES):
            return None
        return q.src_ip, ".".join(labels[-2:])

    for (src, domain), group in _grouped(queries, parent, is_cancelled):
        hits, peak, episodes = _sliding(
            group, limits.window_s, limits.min_subdomains, lambda q: tuple(_labels(q.name))
        )
        if hits:
            yield detection(
                f"subdomains:{src}>{domain}",
                f"{src} queried many names under {domain}",
                f"Up to {peak} different names under {domain} within {limits.window_s} s "
                f"(threshold {limits.min_subdomains}); {episodes} episode(s).",
                hits,
                src,
                peak=peak,
                domain=domain,
            )


def periodicity(
    connections: Sequence[Conn], limits: Periodicity, is_cancelled: CancelCheck
) -> Iterator[Detection]:
    key = lambda c: (c.src_ip, c.dst_ip, c.dst_port, c.protocol)  # noqa: E731
    for (src, dst, port, protocol), group in _grouped(connections, key, is_cancelled):
        if len(group) < limits.min_connections:
            continue
        intervals = [(b.ts_ns - a.ts_ns) / _NS for a, b in pairwise(group)]
        typical = median(intervals)
        if typical < limits.min_interval_s:
            continue
        regular = sum(abs(i - typical) <= limits.max_deviation * typical for i in intervals)
        ratio = regular / len(intervals)
        if ratio < limits.min_regular_ratio:
            continue
        target = dst if port is None else f"{dst}:{port}"
        yield _detection(
            f"{src}>{dst}:{port}/{protocol}",
            f"{src} connected to {target} at regular intervals",
            f"{len(group)} connections (threshold {limits.min_connections}); median interval "
            f"{typical:.1f} s; {regular} of {len(intervals)} intervals are within "
            f"{limits.max_deviation:.0%} of it (required share {limits.min_regular_ratio:.0%}).",
            group,
            src_ip=src,
            dst_ip=dst,
            protocol=protocol,
            observed={"median_interval_s": round(typical, 3), "regular_ratio": round(ratio, 3)},
        )


def volume(
    connections: Sequence[Conn], limits: Volume, is_cancelled: CancelCheck
) -> Iterator[Detection]:
    for src, group in _grouped(connections, lambda c: c.src_ip, is_cancelled):
        hits, peak, episodes = _sliding(group, limits.window_s, limits.min_connections)
        if hits:
            yield _detection(
                f"count:{src}",
                f"{src} opened an unusually high number of connections",
                f"Up to {peak} connections within {limits.window_s} s (threshold "
                f"{limits.min_connections}); {episodes} episode(s).",
                hits,
                src_ip=src,
                observed={"peak": peak},
            )
    for (src, dst), group in _grouped(connections, lambda c: (c.src_ip, c.dst_ip), is_cancelled):
        sent = sum(c.orig_bytes or 0 for c in group)
        if sent >= limits.min_bytes:
            carrying = [c for c in group if c.orig_bytes]
            yield _detection(
                f"bytes:{src}>{dst}",
                f"{src} sent a large amount of data to {dst}",
                f"{sent:,} payload bytes sent in {len(carrying)} connection(s) over the whole "
                f"capture (threshold {limits.min_bytes:,}).",
                carrying,
                src_ip=src,
                dst_ip=dst,
                observed={"bytes": sent},
            )


def evaluate(
    connections: Sequence[Conn] | None,
    queries: Sequence[DnsQuery] | None,
    thresholds: DetectionThresholds,
    is_cancelled: CancelCheck = never_cancelled,
) -> Iterator[tuple[Rule, Detection]]:
    """Run every rule whose input exists (``None`` means it is not available)."""
    plan = (
        (NET_001, repeated_attempts, connections, thresholds.repeated_attempts),
        (NET_002, port_scan, connections, thresholds.port_scan),
        (NET_003, dns_activity, queries, thresholds.dns_activity),
        (NET_004, periodicity, connections, thresholds.periodicity),
        (NET_005, volume, connections, thresholds.volume),
    )
    for rule, function, records, limits in plan:
        if records is None:
            continue
        for detection in function(records, limits, is_cancelled):
            yield rule, detection


RULES = (NET_001, NET_002, NET_003, NET_004, NET_005)
