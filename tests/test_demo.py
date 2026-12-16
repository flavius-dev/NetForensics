"""The demo capture tells the story its guide describes."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from netforensics.core.analysis import AnalysisService
from netforensics.core.cases import CaseService
from netforensics.core.detection.service import DetectionService
from netforensics.core.evidence.service import EvidenceService
from netforensics.storage.database import Database
from test_tshark_integration import _installed as tshark_installed
from test_zeek_integration import _available as zeek_available

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from make_demo import demo_capture


def test_demo_is_reproducible() -> None:
    assert demo_capture() == demo_capture()


@pytest.mark.skipif(
    not (tshark_installed() and zeek_available()), reason="TShark and Zeek are needed"
)
def test_demo_triggers_the_described_findings(database: Database, tmp_path: Path) -> None:
    capture = tmp_path / "demo.pcap"
    capture.write_bytes(demo_capture())
    case = CaseService(database).create("demo")
    item = EvidenceService(database).import_evidence(case.case_id, capture)
    AnalysisService(database, tmp_path / "temp").analyze_and_correlate(item.evidence_id)
    service = DetectionService(database)
    service.run(item.evidence_id)

    findings = service.report(item.evidence_id).findings

    assert sorted(f.rule_id for f in findings) == ["NET-001", "NET-002", "NET-003", "NET-004"]
