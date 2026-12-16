from __future__ import annotations

from netforensics.core.matching import MAX_CANDIDATES, Item, Span, match

T = 1_700_000_000_000_000_000
MS = 1_000_000
A, B = "192.0.2.10", "198.51.100.20"


def event(key: str, kind: str, ts: int, *, reverse: bool = False, **values: object) -> Item:
    ends = (B, 53, A, 5000) if reverse else (A, 5000, B, 53)
    return Item(key, kind, ts, *ends, values=values)


def record(key: str, kind: str, ts: int, connection: int = 1, **values: object) -> Item:
    return Item(key, kind, ts, A, 5000, B, 53, values=values, connection_id=connection)


def span(connection: int, start: int, end: int, port: int = 53) -> Span:
    return Span(connection, start, end, A, 5000, B, port)


DNS = {"txid": 7, "name": "a.test"}


def records(links):
    return {(k.tshark_event_id, k.zeek_event_id): k.method for k in links if k.zeek_event_id}


def connections(links):
    return {(k.tshark_event_id, k.connection_id): k.method for k in links if k.connection_id}


def test_exact_needs_values_and_the_same_microsecond() -> None:
    links = match(
        [
            event("q", "dns_query", T + 7, **DNS),
            event("r", "dns_response", T + 5 * MS, reverse=True, **DNS),
        ],
        [record("z", "dns_transaction", T, **{**DNS, "name": "A.Test."})],
        [span(1, T, T + 5 * MS)],
    )
    # The response has the same values but the record already has a timed partner.
    assert records(links) == {("q", "z"): "exact"}
    assert connections(links) == {("q", 1): "strong", ("r", 1): "strong"}


def test_missing_value_is_only_strong() -> None:
    links = match(
        [event("q", "dns_query", T, name="a.test")],
        [record("z", "dns_transaction", T, **DNS)],
        [span(1, T, T)],
    )
    assert records(links) == {("q", "z"): "strong"}


def test_contradicting_value_is_no_match() -> None:
    links = match(
        [event("q", "dns_query", T, txid=8, name="a.test")],
        [record("z", "dns_transaction", T, **DNS)],
        [],
    )
    assert links == []


def test_duplicate_frames_are_probabilistic_and_both_kept() -> None:
    links = match(
        [event("q1", "dns_query", T, **DNS), event("q2", "dns_query", T, **DNS)],
        [record("z", "dns_transaction", T, **DNS)],
        [],
    )
    assert records(links) == {("q1", "z"): "probabilistic", ("q2", "z"): "probabilistic"}
    assert {link.candidates for link in links} == {2}


def test_different_time_inside_and_outside_the_connection() -> None:
    zeek = [record("z", "dns_transaction", T, **DNS)]
    late = [event("q", "dns_query", T + 500 * MS, **DNS)]
    assert records(match(late, zeek, [span(1, T, T + 900 * MS)])) == {("q", "z"): "strong"}
    assert records(match(late, zeek, [span(1, T, T)])) == {("q", "z"): "probabilistic"}
    too_late = [event("q", "dns_query", T + 5_000 * MS, **DNS)]
    assert match(too_late, zeek, [span(1, T, T)]) == []


def test_long_connection_is_found_long_after_it_started() -> None:
    links = match(
        [event("q", "dns_query", T + 100_000 * MS, **DNS)],
        [record("z", "dns_transaction", T, **DNS)],
        [span(1, T, T + 200_000 * MS)],
    )
    assert records(links) == {("q", "z"): "strong"}
    assert connections(links) == {("q", 1): "strong"}


def test_reused_ports() -> None:
    spans = [span(1, T, T + 10 * MS), span(2, T + 5_000 * MS, T + 5_010 * MS)]
    links = match([event("e", "icmp", T + 5_001 * MS)], [], spans)
    assert connections(links) == {("e", 2): "strong"}
    overlapping = [span(1, T, T + 100 * MS), span(2, T, T + 100 * MS)]
    links = match([event("e", "icmp", T)], [], overlapping)
    assert connections(links) == {("e", 1): "probabilistic", ("e", 2): "probabilistic"}


def test_other_ports_and_missing_addresses_do_not_match() -> None:
    assert match([event("e", "icmp", T)], [], [span(1, T, T, port=54)]) == []
    nameless = Item("e", "icmp", T, None, None, None, None)
    assert match([nameless], [], [span(1, T, T)]) == []


def test_ipv6_spellings_are_equal() -> None:
    frame = Item("e", "icmp", T, "2001:DB8:0::1", None, "2001:db8::2", None)
    connection = Span(1, T, T, "2001:db8::1", None, "2001:db8::2", None)
    assert connections(match([frame], [], [connection])) == {("e", 1): "strong"}


def test_candidates_are_capped() -> None:
    frames = [event("q", "dns_query", T, **DNS)]
    zeek = [record(f"z{i}", "dns_transaction", T, **DNS) for i in range(MAX_CANDIDATES + 5)]
    links = match(frames, zeek, [])
    assert len(links) == MAX_CANDIDATES and links[0].candidates == MAX_CANDIDATES + 5


def test_many_transactions_on_one_connection() -> None:
    count = 5_000
    frames = [event(f"q{i}", "dns_query", T + i * MS, txid=i, name="a.test") for i in range(count)]
    zeek = [
        record(f"z{i}", "dns_transaction", T + i * MS, txid=i, name="a.test") for i in range(count)
    ]
    links = match(frames, zeek, [span(1, T, T + count * MS)])
    assert records(links) == {(f"q{i}", f"z{i}"): "exact" for i in range(count)}
