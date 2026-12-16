"""Filters and the DNS, HTTP and TLS views' data."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from netforensics.core.analysis import AnalysisService
from netforensics.core.errors import ValidationError
from netforensics.core.filters import RecordFilter, parse_filter
from netforensics.core.protocols import ProtocolService
from netforensics.storage.database import Database
from netforensics.storage.repositories.filtering import like_pattern
from test_timeline import analyzed


def test_parse_filter() -> None:
    assert parse_filter({}).empty
    found = parse_filter({"ip": " 2001:DB8::0:1 ", "port": "443", "frame": "7", "protocol": " "})
    assert found == RecordFilter(ip="2001:db8::1", port=443, frame=7)
    assert like_pattern("a_%\\") == "%a\\_\\%\\\\%"


@pytest.mark.parametrize(
    "text",
    [{"ip": "host"}, {"port": "65536"}, {"port": "-1"}, {"frame": "0"}, {"start": "noon"}],
)
def test_invalid_filters(text: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        parse_filter(text)


def test_packet_and_connection_filters(database: Database, tmp_path: Path) -> None:
    evidence_id = analyzed(database, tmp_path)
    service = AnalysisService(database, tmp_path / "temp")
    runs = {run.engine: run.run_id for run in service.list_runs(evidence_id)}

    def frames(**values: object) -> list[int]:
        filters = RecordFilter(**values)
        found = service.packet_page(runs["tshark"], filters, 0, 50)
        assert service.packet_count(runs["tshark"], filters) == len(found)
        return [p.frame_number for p in found]

    everything = frames()
    assert everything == [1, 2, 3]
    first = service.packet_page(runs["tshark"], RecordFilter(), 0, 1)[0]
    assert frames(frame=2) == [2]
    assert 1 in frames(ip=first.src_ip) and 1 in frames(port=first.src_port)
    assert frames(ip="203.0.113.9") == []
    assert frames(start_ns=first.ts_ns, end_ns=first.ts_ns) == [1]
    # A layer below the one in the Protocol column is found too.
    with database.connection() as conn:
        conn.execute("UPDATE packets SET protocols = 'eth:ip:sctp:x' WHERE frame_number = 3")
    assert frames(protocol="SCTP") == [3]
    assert frames(protocol="sct") == []

    total = service.connection_count(runs["zeek"], RecordFilter())
    assert total == 2
    one = service.connection_page(runs["zeek"], RecordFilter(), 0, 1)[0]
    by_protocol = RecordFilter(protocol=one.protocol.upper(), ip=one.dst_ip)
    assert service.connection_count(runs["zeek"], by_protocol) >= 1
    assert service.connection_count(runs["zeek"], replace(by_protocol, state="nope")) == 0


def test_protocol_rows_merge_and_search(database: Database, tmp_path: Path) -> None:
    evidence_id = analyzed(database, tmp_path)
    service = ProtocolService(database)

    def page(protocol: str, **values: object):
        return service.page(evidence_id, protocol, RecordFilter(**values), 0, 50)

    dns = page("dns")
    assert dns.engines == ("tshark", "zeek") and dns.total == len(dns.rows) >= 1
    assert any("Most queried names" in line for line in dns.summaries)
    assert page("dns", search="no-such-name").total == 0
    assert page("dns", search="%").total == 0  # literal, not a wildcard
    with pytest.raises(ValidationError):
        page("dns", ip="x")

    name = dns.rows[0].cells[1]
    assert page("dns", search=name.upper()).total >= 1
    assert service.page("nothing", "tls", RecordFilter(), 0, 5).summaries == []
