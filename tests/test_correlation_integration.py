"""Real TShark and Zeek on the same synthetic capture; skipped if not available."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import capture_factory as cf
from netforensics.core.analysis import AnalysisService
from netforensics.core.cases import CaseService
from netforensics.core.detection.service import DetectionService
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.filters import RecordFilter
from netforensics.core.models import RunStatus
from netforensics.core.navigation import NavigationService
from netforensics.core.protocols import ProtocolService
from netforensics.core.timeline import TimelineService
from netforensics.reporting.service import ReportService
from netforensics.storage.database import Database
from netforensics.storage.repositories.timeline_repository import TimelineFilter
from test_tshark_integration import _installed as tshark_installed
from test_zeek_integration import _available as zeek_available
from test_zeek_integration import traffic

pytestmark = pytest.mark.skipif(
    not (tshark_installed() and zeek_available()), reason="TShark and Zeek are needed"
)


def test_both_engines_merge_on_the_timeline(database: Database, tmp_path: Path) -> None:
    case = CaseService(database).create("case")
    capture = tmp_path / "a.pcap"
    capture.write_bytes(traffic())
    item = EvidenceService(database).import_evidence(case.case_id, capture)

    results, links = AnalysisService(database, tmp_path / "temp").analyze_and_correlate(
        item.evidence_id
    )

    assert [r.status for r in results] == [RunStatus.COMPLETED] * 2
    timeline = TimelineService(database)
    page = timeline.page(item.evidence_id, TimelineFilter(), 0, 200)
    found = {(e.entry_type, e.source, e.correlation) for e in page.entries}
    for kind in ("dns_query", "http_request", "tls_client_hello"):
        assert (kind, "TShark + Zeek", "exact") in found, found
    types = {e.entry_type for e in page.entries}
    assert not types & {"dns_transaction", "http_transaction", "tls_session"}
    assert links.exact == 3 and links.probabilistic == 0
    request = next(e for e in page.entries if e.entry_type == "http_request")
    details = "\n".join(timeline.provenance(request.key))
    assert f"frame {request.frame_number}" in details and "exact -> Zeek record" in details
    assert request.src_ip == cf.CLIENT


def test_real_engines_report_a_port_scan(database: Database, tmp_path: Path) -> None:
    case = CaseService(database).create("case")
    capture = tmp_path / "scan.pcap"
    capture.write_bytes(cf.capture_of(*(cf.tcp(41000 + i, 1000 + i) for i in range(25))))
    item = EvidenceService(database).import_evidence(case.case_id, capture)
    AnalysisService(database, tmp_path / "temp").analyze_and_correlate(item.evidence_id)

    service = DetectionService(database)
    service.run(item.evidence_id)

    [finding] = service.report(item.evidence_id).findings
    assert finding.rule_id == "NET-002" and finding.evidence_total == 25
    records = service.supporting(finding.finding_id, 100)
    assert [r.frames for r in records] == [(frame,) for frame in range(1, 26)]
    assert {r.frames_note for r in records} == {"matched by endpoints and time"}


def test_real_engines_fill_the_protocol_views(database: Database, tmp_path: Path) -> None:
    case = CaseService(database).create("case")
    capture = tmp_path / "a.pcap"
    capture.write_bytes(traffic())
    item = EvidenceService(database).import_evidence(case.case_id, capture)
    analysis = AnalysisService(database, tmp_path / "temp")
    analysis.analyze_and_correlate(item.evidence_id)
    service = ProtocolService(database)

    rows = {
        name: service.page(item.evidence_id, name, RecordFilter(), 0, 50).rows
        for name in ("dns", "http", "tls")
    }

    for name, found in rows.items():
        assert any(row.seen_by == "TShark + Zeek" for row in found), name
    request = next(r for r in rows["http"] if r.cells[0] == "POST" or r.cells[0] == "GET")
    assert request.cells[1] == "example.test" and request.cells[3], request.cells
    run = next(r for r in analysis.list_runs(item.evidence_id) if r.engine == "tshark")
    web = analysis.packet_page(run.run_id, RecordFilter(protocol="tcp", port=80), 0, 50)
    assert web and all(":tcp" in p.protocols for p in web)


def test_real_engines_navigate_from_a_scan_to_its_syn_frame(
    database: Database, tmp_path: Path
) -> None:
    case = CaseService(database).create("case")
    capture = tmp_path / "scan.pcap"
    capture.write_bytes(cf.capture_of(*(cf.tcp(41000 + i, 1000 + i) for i in range(25))))
    item = EvidenceService(database).import_evidence(case.case_id, capture)
    analysis = AnalysisService(database, tmp_path / "temp")
    analysis.analyze_and_correlate(item.evidence_id)
    detection = DetectionService(database)
    detection.run(item.evidence_id)
    [finding] = detection.report(item.evidence_id).findings
    navigation = NavigationService(database)

    [to_connections] = navigation.from_finding(finding.finding_id)
    connections = analysis.connection_page(to_connections.run_id, to_connections.filters, 0, 100)
    [to_packets] = navigation.from_connection(connections[6].connection_id)
    packets = analysis.packet_page(to_packets.run_id, to_packets.filters, 0, 10)

    assert len(connections) == 25 and [p.frame_number for p in packets] == [7]
    [back] = navigation.from_packet(to_packets.run_id, item.evidence_id, 7)
    assert back.finding_ids == (finding.finding_id,)


def test_real_engines_fill_a_report(database: Database, tmp_path: Path) -> None:
    case = CaseService(database).create("case")
    capture = tmp_path / "a.pcap"
    capture.write_bytes(traffic())
    item = EvidenceService(database).import_evidence(case.case_id, capture)
    AnalysisService(database, tmp_path / "temp").analyze_and_correlate(item.evidence_id)
    DetectionService(database).run(item.evidence_id)

    reports = ReportService(database, tmp_path / "reports")
    result = reports.generate(case.case_id, formats=["json", "html"])

    content = json.loads((result.directory / "report.json").read_text("ascii"))["content"]
    [section] = content["evidence"]
    assert section["integrity"]["status"] == "match"
    assert all(run["hashes_match_import"] and run["tool_versions"] for run in section["analyses"])
    assert {e["seen_by"] for e in section["timeline"]["entries"]} >= {"TShark + Zeek", "Zeek"}
    assert section["statistics"]["packets"]["packets"] > 0
    # Neither the data folder nor the program folders are named.
    text = (result.directory / "report.json").read_text("ascii")
    assert tmp_path.name not in text and "Program Files" not in text
