from __future__ import annotations

import sys
from pathlib import Path

import pytest

from capture_factory import pcap_bytes
from netforensics.core.analysis import AnalysisService
from netforensics.core.audit import AuditService
from netforensics.core.cases import CaseService
from netforensics.core.correlation import CorrelationService
from netforensics.core.engines.tshark import TShark
from netforensics.core.engines.zeek import Zeek
from netforensics.core.errors import OperationCancelled, ValidationError
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.filters import parse_utc
from netforensics.core.timeline import TimelineService
from netforensics.storage.database import Database
from netforensics.storage.repositories.timeline_repository import TimelineFilter

FAKES = Path(__file__).parent


def analyzed(database: Database, tmp_path: Path) -> str:
    case = CaseService(database).create("case")
    capture = tmp_path / "a.pcap"
    capture.write_bytes(pcap_bytes(packets=3))
    item = EvidenceService(database).import_evidence(case.case_id, capture)
    AnalysisService(
        database,
        tmp_path / "temp",
        tool_factory=lambda: TShark([sys.executable, str(FAKES / "fake_tshark.py"), "ok"]),
        zeek_factory=lambda: Zeek([sys.executable, str(FAKES / "fake_zeek.py"), "ok"]),
    ).analyze_and_correlate(item.evidence_id)
    return item.evidence_id


def test_filters_order_and_failures(database: Database, tmp_path: Path) -> None:
    evidence_id = analyzed(database, tmp_path)
    timeline = TimelineService(database)

    def page(**filters: object):
        return timeline.page(evidence_id, TimelineFilter(**filters), 0, 100)

    everything = page()
    assert everything.engines == ("tshark", "zeek") and everything.total == 4
    assert [e.ts_ns for e in everything.entries] == sorted(e.ts_ns for e in everything.entries)
    assert page(entry_type="connection").total == 2
    assert page(protocol="UDP").total == 1
    assert page(protocol="dns").total == 1
    assert page(dst_ip="198.51.100.20").total == 4
    assert page(src_ip="203.0.113.9").total == 0
    assert page(start_ns=parse_utc("2023-11-14 22:13:21")).total == 1
    assert len(timeline.page(evidence_id, TimelineFilter(), 3, 100).entries) == 1
    with pytest.raises(ValidationError):
        page(src_ip="x")

    with database.connection() as conn:
        conn.execute("UPDATE connections SET conn_state = 'REJ', protocol = 'tcp'")
    assert page(entry_type="connection_failure").total == 2


def test_recorrelating_replaces_links_and_is_audited(database: Database, tmp_path: Path) -> None:
    evidence_id = analyzed(database, tmp_path)
    service = CorrelationService(database)
    first = service.correlate(evidence_id)
    assert first == service.correlate(evidence_id)
    actions = [e.action for e in AuditService(database).recent()]
    assert actions.count("correlation.completed") == 3
    assert AuditService(database).verify().ok


def test_correlation_needs_both_engines(database: Database) -> None:
    assert CorrelationService(database).correlate("nothing") is None


def test_cancelled_correlation_changes_nothing(database: Database, tmp_path: Path) -> None:
    evidence_id = analyzed(database, tmp_path)
    with database.connection() as conn:
        conn.execute(
            "INSERT INTO events (event_id, run_id, evidence_id, event_type, ts_ns, source_engine)"
            " SELECT 'x', run_id, evidence_id, 'icmp', 1, 'tshark' FROM analysis_runs"
            " WHERE json_extract(config_json, '$.engine') = 'tshark'"
        )
    before = len(AuditService(database).recent())
    with pytest.raises(OperationCancelled):
        CorrelationService(database).correlate(evidence_id, is_cancelled=lambda: True)
    assert len(AuditService(database).recent()) == before


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", None),
        ("2023-11-14 22:13:20", 1_700_000_000_000_000_000),
        ("2023-11-14T22:13:20.000000007", 1_700_000_000_000_000_007),
        ("1970-01-01", 0),
    ],
)
def test_parse_utc(text: str, expected: int | None) -> None:
    assert parse_utc(text) == expected


@pytest.mark.parametrize("text", ["yesterday", "2023-13-01", "2023-11-14 22", "14.11.2023"])
def test_parse_utc_rejects(text: str) -> None:
    with pytest.raises(ValidationError):
        parse_utc(text)
