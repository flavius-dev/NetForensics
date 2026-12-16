"""Positive and negative cases for NET-001 … NET-005."""

from __future__ import annotations

import pytest

from netforensics.config.detection import DetectionThresholds, parse_thresholds
from netforensics.core.detection.model import Conn, DnsQuery
from netforensics.core.detection.rules import evaluate
from netforensics.core.errors import OperationCancelled

S = 1_000_000_000
T = 1_700_000_000 * S
SRC, DST = "192.0.2.10", "198.51.100.20"


def conn(
    i: int,
    at_s: float,
    port: int = 80,
    dst: str = DST,
    state: str = "SF",
    sent: int = 100,
) -> Conn:
    return Conn(i, T + int(at_s * S), SRC, 40000 + i % 20000, dst, port, "tcp", state, sent)


def query(i: int, at_s: float, name: str, qtype: str = "A") -> DnsQuery:
    return DnsQuery(f"e{i:05}", T + int(at_s * S), SRC, name, qtype)


def run(connections=(), queries=(), thresholds: DetectionThresholds | None = None):
    found = evaluate(list(connections), list(queries), thresholds or DetectionThresholds())
    return [(rule.rule_id, detection) for rule, detection in found]


def ids(results) -> list[str]:
    return sorted(rule_id for rule_id, _ in results)


# -- NET-001 ---------------------------------------------------------------


def test_repeated_failures_at_the_threshold() -> None:
    [(rule_id, found)] = run(conn(i, i, state="REJ") for i in range(10))
    assert rule_id == "NET-001" and len(found.evidence) == 10
    assert found.src_ip == SRC and found.dst_ip == DST and found.ts_last_ns == T + 9 * S


@pytest.mark.parametrize(
    "connections",
    [
        [conn(i, i, state="REJ") for i in range(9)],  # one below
        [conn(i, i * 10, state="REJ") for i in range(10)],  # spread over 90 s
        [conn(i, i, state="SF") for i in range(10)],  # successful
    ],
)
def test_repeated_attempts_negative(connections: list[Conn]) -> None:
    assert "NET-001" not in ids(run(connections))


def test_separate_episodes_make_one_finding() -> None:
    burst = [conn(i, i, state="S0") for i in range(10)]
    later = [conn(100 + i, 500 + i, state="S0") for i in range(12)]
    [(_, found)] = run(burst + later)
    assert found.observed == {"peak": 12, "attempts": 22, "episodes": 2}


# -- NET-002 ---------------------------------------------------------------


def test_vertical_and_horizontal_scans() -> None:
    vertical = run(conn(i, i, port=1000 + i, state="S0") for i in range(20))
    assert ids(vertical) == ["NET-002"] and vertical[0][1].dst_ip == DST
    horizontal = run(conn(i, i, port=445, dst=f"198.51.100.{i}", state="S0") for i in range(20))
    assert ids(horizontal) == ["NET-002"] and horizontal[0][1].dst_ip is None


@pytest.mark.parametrize(
    "connections",
    [
        [conn(i, i, port=1000 + i, state="S0") for i in range(19)],
        # Browsing: many hosts on 443, all successful.
        [conn(i, i, port=443, dst=f"198.51.100.{i}") for i in range(60)],
        # Many ports, but half of the attempts succeed.
        [conn(i, i, port=1000 + i, state="S0" if i % 2 else "SF") for i in range(40)],
    ],
)
def test_port_scan_negative(connections: list[Conn]) -> None:
    assert run(connections) == []


def test_scan_is_not_hidden_by_successful_traffic_to_the_same_host() -> None:
    normal = [conn(i, i * 0.05) for i in range(1200)]
    scan = [conn(5000 + i, i, port=1000 + i, state="S0") for i in range(30)]
    found = dict(run(normal + scan))
    assert len(found["NET-002"].evidence) == 30


# -- NET-003 ---------------------------------------------------------------


def test_query_rate_subdomains_and_long_labels() -> None:
    rate = run(queries=[query(i, i * 0.5, "example.test") for i in range(100)])
    assert ids(rate) == ["NET-003"] and "high rate" in rate[0][1].title
    names = run(queries=[query(i, i, f"h{i}.example.test") for i in range(30)])
    assert ids(names) == ["NET-003"] and names[0][1].observed["domain"] == "example.test"
    long = run(queries=[query(1, 0, "a" * 51 + ".example.test")])
    assert ids(long) == ["NET-003"] and long[0][1].observed["longest"] == 51


def _pairs(names: int, gap_s: float, second: str) -> list[DnsQuery]:
    """``names`` lookups, each asked twice ``gap_s`` apart: type A, then ``second``."""
    return [
        query(2 * n + k, n * 0.5 + k * gap_s, f"site{n}.test", ("A", second)[k])
        for n in range(names)
        for k in (0, 1)
    ]


def test_lookup_rate_counts_record_types_once() -> None:
    # 99 names with two types each are 198 queries but 99 lookups.
    assert run(queries=_pairs(99, 0.001, "HTTPS")) == []
    (found,) = run(queries=_pairs(100, 0.001, "HTTPS"))
    assert found[1].observed["peak"] == 100
    # All the queries behind the lookups stay linked to the finding.
    assert len(found[1].evidence) == 200


@pytest.mark.parametrize(("gap_s", "second"), [(0.001, "A"), (2.0, "HTTPS")])
def test_repeated_or_late_queries_are_separate_lookups(gap_s: float, second: str) -> None:
    (found,) = run(queries=_pairs(60, gap_s, second))
    assert found[0] == "NET-003" and "high rate" in found[1].title


@pytest.mark.parametrize(
    "queries",
    [
        [query(i, i * 0.5, "_service._tcp.local", "PTR") for i in range(150)],
        [query(i, i * 0.5, "example.test") for i in range(99)],
        [query(i, i, f"h{i}.example.test") for i in range(29)],
        # The same few names over and over are not many subdomains.
        [query(i, i, f"h{i % 5}.example.test") for i in range(60)],
        [query(1, 0, "a" * 50 + ".example.test")],
        # Reverse lookups share a zone by design.
        [query(i, i, f"{i}.2.0.192.in-addr.arpa") for i in range(60)],
    ],
)
def test_dns_negative(queries: list[DnsQuery]) -> None:
    assert run(queries=queries) == []


# -- NET-004 ---------------------------------------------------------------


def test_periodic_connections_with_jitter_and_one_gap() -> None:
    times = [0, 60, 121, 180, 240, 299, 360, 600, 660, 720]
    [(rule_id, found)] = run(conn(i, t) for i, t in enumerate(times))
    assert rule_id == "NET-004" and found.observed["median_interval_s"] == 60


@pytest.mark.parametrize(
    "times",
    [
        [i * 60 for i in range(7)],  # too few
        [i * 2 for i in range(20)],  # faster than the minimum interval
        [0, 5, 70, 80, 300, 310, 600, 900, 905, 2000],  # irregular
    ],
)
def test_periodicity_negative(times: list[int]) -> None:
    assert run(conn(i, t) for i, t in enumerate(times)) == []


# -- NET-005 ---------------------------------------------------------------


def test_connection_count_and_bytes() -> None:
    many = run(conn(i, i * 0.1) for i in range(500))
    assert ids(many) == ["NET-005"] and len(many[0][1].evidence) == 500
    heavy = run([conn(1, 0, sent=60_000_000), conn(2, 1000, sent=40_000_000)])
    assert ids(heavy) == ["NET-005"] and heavy[0][1].observed["bytes"] == 100_000_000


def test_volume_negative() -> None:
    assert run(conn(i, i * 0.1) for i in range(499)) == []
    assert run([conn(1, 0, sent=99_999_999)]) == []


# -- general ---------------------------------------------------------------


def test_thresholds_are_configurable_and_results_reproducible() -> None:
    connections = [conn(i, i, state="REJ") for i in range(3)]
    limits = parse_thresholds({"NET-001": {"min_attempts": 3}})
    assert limits.repeated_attempts.window_s == 60
    first = run(connections, thresholds=limits)
    assert ids(first) == ["NET-001"]
    assert first == run(reversed(connections), thresholds=limits)


@pytest.mark.parametrize(
    "value",
    [
        [],
        {"NET-009": {}},
        {"NET-001": {"min_attempt": 3}},
        {"NET-001": {"min_attempts": 0}},
        {"NET-001": {"min_attempts": 2.5}},
        {"NET-001": {"min_attempts": True}},
        {"NET-002": {"min_failed_ratio": 1.5}},
    ],
)
def test_invalid_thresholds_are_rejected(value: object) -> None:
    with pytest.raises(ValueError):
        parse_thresholds(value)


def test_cancellation() -> None:
    with pytest.raises(OperationCancelled):
        list(evaluate([conn(1, 0)], [], DetectionThresholds(), lambda: True))


def test_unavailable_input_skips_the_rule() -> None:
    assert list(evaluate(None, None, DetectionThresholds())) == []
