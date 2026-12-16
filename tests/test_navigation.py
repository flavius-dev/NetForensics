"""Each jump must arrive at the right records."""

from __future__ import annotations

from pathlib import Path

from netforensics.core.analysis import AnalysisService
from netforensics.core.detection.service import DetectionService
from netforensics.core.filters import RecordFilter
from netforensics.core.navigation import NavigationService, Target
from netforensics.core.timeline import TimelineService
from netforensics.storage.database import Database
from netforensics.storage.repositories.timeline_repository import TimelineFilter
from test_detection import LOW
from test_timeline import analyzed


def by_section(targets: list[Target]) -> dict[str, Target]:
    return {target.section: target for target in targets}


def test_every_jump_arrives(database: Database, tmp_path: Path) -> None:
    evidence_id = analyzed(database, tmp_path)
    # The fake TShark reports bare frames, so give them the DNS connection's
    # endpoints and one protocol event.
    with database.connection() as conn:
        conn.execute(
            "UPDATE packets SET src_ip = '192.0.2.10', src_port = 40000, "
            "dst_ip = '198.51.100.20', dst_port = 53"
        )
        conn.execute(
            "INSERT INTO events (event_id, run_id, evidence_id, event_type, frame_number, "
            "ts_ns, source_engine) SELECT run_id || ':1:0', run_id, evidence_id, 'icmp', 1, "
            "ts_ns, 'tshark' FROM packets WHERE frame_number = 1"
        )
    DetectionService(database, LOW).run(evidence_id)
    analysis = AnalysisService(database, tmp_path / "temp")
    navigation = NavigationService(database)
    timeline = TimelineService(database)
    entries = timeline.page(evidence_id, TimelineFilter(), 0, 50).entries

    def shown(target: Target) -> list:
        if target.section == "packets":
            return analysis.packet_page(target.run_id, target.filters, 0, 50)
        return analysis.connection_page(target.run_id, target.filters, 0, 50)

    # A TShark event leads to exactly its frame.
    event = next(e for e in entries if e.frame_number is not None)
    packets = by_section(navigation.from_row(event.key))["packets"]
    assert [p.frame_number for p in shown(packets)] == [event.frame_number]

    # A finding leads to its connections, which lead back to the list of findings.
    finding = next(e for e in entries if e.entry_type == "finding")
    targets = by_section(navigation.from_row(finding.key))
    assert targets["findings"].finding_ids == (finding.key[2:],)
    connections = shown(targets["connections"])
    assert len(connections) == 2

    # A Zeek record leads to its connection.
    record = next(e for e in entries if e.entry_type == "dns_transaction")
    assert len(shown(by_section(navigation.from_row(record.key))["connections"])) == 1

    # A connection leads to packets with the same endpoints.
    connection = next(e for e in entries if e.entry_type == "connection" and e.protocol == "udp")
    targets = by_section(navigation.from_row(connection.key))
    assert [c.connection_id for c in shown(targets["connections"])] == [int(connection.key[2:])]
    ends = {(connection.src_ip, connection.src_port), (connection.dst_ip, connection.dst_port)}
    assert len(shown(targets["packets"])) == 3
    for packet in shown(targets["packets"]):
        assert {(packet.src_ip, packet.src_port), (packet.dst_ip, packet.dst_port)} == ends
    assert [t.section for t in navigation.from_connection(int(connection.key[2:]))] == ["packets"]

    # A packet of a connection in a finding leads to that finding.
    tshark = next(r for r in analysis.list_runs(evidence_id) if r.engine == "tshark")
    found = [
        navigation.from_packet(tshark.run_id, evidence_id, p.frame_number)
        for p in analysis.packet_page(tshark.run_id, RecordFilter(), 0, 50)
    ]
    assert any(t and t[0].finding_ids == (finding.key[2:],) for t in found)


def test_unknown_records_lead_nowhere(database: Database) -> None:
    navigation = NavigationService(database)
    assert navigation.from_row("nothing") == []
    assert navigation.from_row("c:999") == []
    assert navigation.from_row("f:nothing") == []
    assert navigation.from_finding("nothing") == []
    assert navigation.from_packet("run", "evidence", 1) == []
