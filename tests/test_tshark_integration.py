"""End to end with the real TShark on synthetic traffic; skipped if not installed."""

from __future__ import annotations

from pathlib import Path

import pytest

import capture_factory as cf
from netforensics.core.analysis import AnalysisService
from netforensics.core.cases import CaseService
from netforensics.core.engines.tshark import find_tshark
from netforensics.core.errors import ToolError
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.filters import RecordFilter
from netforensics.core.models import RunStatus
from netforensics.storage.database import Database


def _installed() -> bool:
    try:
        find_tshark()
    except ToolError:
        return False
    return True


pytestmark = pytest.mark.skipif(not _installed(), reason="TShark is not installed")


def analyze(database: Database, tmp_path: Path, name: str, content: bytes):
    case = CaseService(database).create(name)
    capture = tmp_path / name
    capture.write_bytes(content)
    item = EvidenceService(database).import_evidence(case.case_id, capture)
    service = AnalysisService(database, tmp_path / "temp")
    return service, service.analyze(item.evidence_id)


def test_protocols_and_redaction(database: Database, tmp_path: Path) -> None:
    content = cf.capture_of(
        cf.tcp(50001, 80),
        cf.dns_query(),
        cf.dns_response(rcode=3),
        cf.http_request(b"/login?user=bob&token=SECRET\t\x01#SECRET", method=b"POST"),
        cf.http_response(404),
        cf.tls_client_hello(),
        cf.icmp_echo(),
        cf.tcp(1, 2, src=cf.CLIENT6, dst=cf.SERVER6),
        cf.tcp(50003, 21, cf.PSH_ACK, b"PASS SECRET\r\n"),
    )
    # A non-ASCII, spaced file name must survive the command line.
    service, result = analyze(database, tmp_path, "probă captură.pcap", content)

    assert (result.status, result.packets) == (RunStatus.COMPLETED, 9), result.message
    (run,) = service.list_runs(_evidence_id(database))
    packets = service.packet_page(run.run_id, RecordFilter(), 0, 100)
    syn = packets[0]
    assert (syn.src_ip, syn.src_port, syn.dst_ip, syn.dst_port) == (
        cf.CLIENT,
        50001,
        cf.SERVER,
        80,
    )
    assert syn.tcp_flags == "0x0002"
    assert syn.ts_ns == cf.BASE_TIME_S * 1_000_000_000 + 7
    assert packets[7].src_ip == cf.CLIENT6

    events = [e for p in packets for e in service.frame_events(run.run_id, p.frame_number)]
    assert [(e.frame_number, e.event_type) for e in events] == [
        (2, "dns_query"),
        (3, "dns_response"),
        (4, "http_request"),
        (5, "http_response"),
        (6, "tls_client_hello"),
        (7, "icmp"),
    ]
    assert "secure.example.test" in events[4].details_json
    assert "user=***&token=***" in events[2].description

    with database.connection() as conn:
        dump = "\n".join(conn.iterdump())
    assert "SECRET" not in dump


def test_truncated_capture_is_incomplete(database: Database, tmp_path: Path) -> None:
    content = cf.capture_of(cf.tcp(1, 2), cf.tcp(1, 2))[:-5]
    _, result = analyze(database, tmp_path, "cut.pcap", content)
    assert (result.status, result.packets) == (RunStatus.FAILED, 1)
    assert "cut short" in result.message


def _evidence_id(database: Database) -> str:
    with database.connection() as conn:
        return conn.execute("SELECT evidence_id FROM evidence").fetchone()[0]
