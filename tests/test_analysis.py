from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

from capture_factory import pcap_bytes
from netforensics.core import analysis as analysis_module
from netforensics.core.analysis import AnalysisService
from netforensics.core.audit import AuditService
from netforensics.core.cases import CaseService
from netforensics.core.engines.tshark import TShark
from netforensics.core.errors import ToolError, ValidationError
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.filters import RecordFilter
from netforensics.core.models import CaseStatus, Evidence, RunStatus, VerificationStatus
from netforensics.storage.database import Database
from netforensics.storage.repositories.stats_repository import StatsRepository

FAKE = Path(__file__).with_name("fake_tshark.py")


@pytest.fixture
def item(database: Database, tmp_path: Path) -> Evidence:
    case = CaseService(database).create("case")
    capture = tmp_path / "a.pcap"
    capture.write_bytes(pcap_bytes(packets=3))
    return EvidenceService(database).import_evidence(case.case_id, capture)


def service(database: Database, tmp_path: Path, behaviour: str = "ok") -> AnalysisService:
    return AnalysisService(
        database,
        tmp_path / "temp",
        tool_factory=lambda: TShark([sys.executable, str(FAKE), behaviour]),
    )


def stats(database: Database):
    with database.connection() as conn:
        return StatsRepository(conn).dashboard_stats()


def test_completed_run(database: Database, tmp_path: Path, item: Evidence) -> None:
    analysis = service(database, tmp_path)
    seen: list[int] = []

    result = analysis.analyze(item.evidence_id, progress=lambda done, total: seen.append(done))

    assert (result.status, result.packets) == (RunStatus.COMPLETED, 3)
    assert seen == sorted(seen) and seen[-1] == 1000
    (run,) = analysis.list_runs(item.evidence_id)
    content = Path(item.original_path).read_bytes()
    assert run.sha256_before == run.sha256_after == hashlib.sha256(content).hexdigest()
    assert json.loads(run.tool_versions_json)["tshark"] == "5.0.0"
    stored = EvidenceService(database).list_for_case(item.case_id)[0]
    assert stored.last_verification_status is VerificationStatus.MATCH
    assert "<evidence>" in json.loads(run.config_json)["arguments"]
    assert [p.frame_number for p in analysis.packet_page(run.run_id, RecordFilter(), 1, 10)] == [
        2,
        3,
    ]
    assert analysis.packet_count(run.run_id, RecordFilter()) == 3
    actions = [e.action for e in AuditService(database).recent()]
    assert actions[:2] == ["analysis.completed", "analysis.started"]
    assert AuditService(database).verify().ok


def test_reanalysis_does_not_double_the_counts(
    database: Database, tmp_path: Path, item: Evidence
) -> None:
    analysis = service(database, tmp_path)
    analysis.analyze(item.evidence_id)
    analysis.analyze(item.evidence_id)
    assert len(analysis.list_runs(item.evidence_id)) == 2
    assert stats(database).packets == 3


@pytest.mark.parametrize("behaviour", ["crash", "garbage"])
def test_failed_run_is_incomplete_and_not_counted(
    database: Database, tmp_path: Path, item: Evidence, behaviour: str
) -> None:
    analysis = service(database, tmp_path, behaviour)
    result = analysis.analyze(item.evidence_id)
    assert result.status is RunStatus.FAILED and result.message
    assert result.packets == (3 if behaviour == "crash" else 0)
    (run,) = analysis.list_runs(item.evidence_id)
    assert run.error_message == result.message and run.sha256_after
    assert stats(database).packets == 0


def test_cancelled_run_keeps_no_results(
    database: Database, tmp_path: Path, item: Evidence, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(analysis_module, "_BATCH", 1)
    analysis = service(database, tmp_path, "hang")
    stored: list[int] = []

    def cancelled() -> bool:
        with database.connection() as conn:
            stored.append(conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0])
        return stored[-1] > 0

    result = analysis.analyze(item.evidence_id, is_cancelled=cancelled)

    assert (result.status, result.packets) == (RunStatus.CANCELLED, 0)
    assert max(stored) > 0
    with database.connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 0


def test_changed_file_is_not_analyzed(database: Database, tmp_path: Path, item: Evidence) -> None:
    Path(item.original_path).write_bytes(pcap_bytes(packets=4))
    result = service(database, tmp_path).analyze(item.evidence_id)
    assert result.status is RunStatus.FAILED and "INTEGRITY" in result.message
    assert result.packets == 0
    stored = EvidenceService(database).list_for_case(item.case_id)[0]
    assert stored.last_verification_status is VerificationStatus.MISMATCH


def test_change_during_analysis_fails_the_run(
    database: Database, tmp_path: Path, item: Evidence, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = analysis_module.parse_line

    def parse_and_modify(line: str):
        Path(item.original_path).write_bytes(pcap_bytes(packets=4))
        return original(line)

    monkeypatch.setattr(analysis_module, "parse_line", parse_and_modify)
    result = service(database, tmp_path).analyze(item.evidence_id)
    assert result.status is RunStatus.FAILED and "INTEGRITY" in result.message


def test_missing_file(database: Database, tmp_path: Path, item: Evidence) -> None:
    Path(item.original_path).unlink()
    result = service(database, tmp_path).analyze(item.evidence_id)
    assert result.status is RunStatus.FAILED and "not at its recorded path" in result.message


def test_missing_tool_creates_no_run(database: Database, tmp_path: Path, item: Evidence) -> None:
    analysis = AnalysisService(database, tmp_path / "temp", tshark_path=tmp_path / "absent")
    with pytest.raises(ToolError):
        analysis.analyze(item.evidence_id)
    assert analysis.list_runs(item.evidence_id) == []


def test_closed_case_cannot_be_analyzed(database: Database, tmp_path: Path, item: Evidence) -> None:
    CaseService(database).set_status(item.case_id, CaseStatus.CLOSED)
    with pytest.raises(ValidationError):
        service(database, tmp_path).analyze(item.evidence_id)
