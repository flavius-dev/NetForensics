"""End to end with the real Zeek on synthetic traffic; skipped if not available."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import capture_factory as cf
from netforensics.core.analysis import AnalysisService
from netforensics.core.cases import CaseService
from netforensics.core.engines.zeek import locate_zeek
from netforensics.core.errors import ToolError
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.filters import RecordFilter
from netforensics.core.models import RunStatus
from netforensics.storage.database import Database


def _available() -> bool:
    try:
        locate_zeek("/opt/zeek/bin/zeek").version()
    except ToolError:
        return False
    return True


pytestmark = pytest.mark.skipif(not _available(), reason="Zeek is not available")


def analyze(database: Database, tmp_path: Path, name: str, content: bytes):
    case = CaseService(database).create(name)
    capture = tmp_path / name
    capture.write_bytes(content)
    item = EvidenceService(database).import_evidence(case.case_id, capture)
    service = AnalysisService(database, tmp_path / "temp")
    return item, service, service.analyze_zeek(item.evidence_id)


def traffic() -> bytes:
    request = (
        b"POST /login?user=bob&token=SECRET HTTP/1.1\r\nHost: example.test\r\n"
        b"Authorization: Basic U0VDUkVU\r\nContent-Length: 0\r\n\r\n"
    )
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
    return cf.capture_of(
        cf.dns_query(),
        cf.dns_response(),
        *cf.tcp_exchange(40001, 80, request, response),
        *cf.tcp_exchange(40002, 443, cf.tls_client_hello()[54:], b""),
        cf.icmp_echo(),
    )


def test_connections_and_records(database: Database, tmp_path: Path) -> None:
    # A non-ASCII, spaced name must survive the Windows-to-Linux path translation.
    item, service, result = analyze(database, tmp_path, "probă captură.pcap", traffic())

    assert result.status is RunStatus.COMPLETED, result.message
    (run,) = service.list_runs(item.evidence_id)
    assert json.loads(run.tool_versions_json)["zeek"].startswith("9.")
    connections = service.connection_page(run.run_id, RecordFilter(), 0, 50)
    assert sorted(c.dst_port or 0 for c in connections) == [0, 53, 80, 443]
    found = {
        e.event_type: e for c in connections for e in service.connection_events(c.connection_id)
    }
    assert set(found) >= {"dns_transaction", "http_transaction", "tls_session", "file_transfer"}
    assert "secure.example.test" in found["tls_session"].details_json
    assert "user=***&token=***" in found["http_transaction"].description
    with database.connection() as conn:
        dump = "\n".join(conn.iterdump())
    assert "SECRET" not in dump and "U0VDUkVU" not in dump


def test_pcapng_is_accepted_and_ids_are_reproducible(database: Database, tmp_path: Path) -> None:
    item, service, first = analyze(database, tmp_path, "a.pcapng", cf.pcapng_of(traffic()))
    second = service.analyze_zeek(item.evidence_id)
    assert (first.status, second.status) == (RunStatus.COMPLETED,) * 2, first.message
    uids = [
        sorted(c.zeek_uid for c in service.connection_page(run.run_id, RecordFilter(), 0, 50))
        for run in service.list_runs(item.evidence_id)
    ]
    assert len(uids[0]) == 4 and uids[0] == uids[1]


def test_truncated_capture_is_incomplete(database: Database, tmp_path: Path) -> None:
    _, _, result = analyze(database, tmp_path, "cut.pcap", traffic()[:-5])
    assert result.status is RunStatus.FAILED
    assert "truncated" in result.message
