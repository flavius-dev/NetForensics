from __future__ import annotations

from pathlib import Path

import pytest

from netforensics.config.detection import parse_thresholds
from netforensics.config.settings import ConfigError, load_settings
from netforensics.core.audit import AuditService
from netforensics.core.detection.service import DetectionService
from netforensics.core.errors import OperationCancelled
from netforensics.core.timeline import TimelineService
from netforensics.storage.database import Database
from netforensics.storage.repositories.stats_repository import StatsRepository
from netforensics.storage.repositories.timeline_repository import TimelineFilter
from test_timeline import analyzed

# The fake engines report little traffic, so lower the limit to get a finding.
LOW = parse_thresholds({"NET-005": {"min_connections": 2}})


def test_findings_are_stored_traced_and_replaced(database: Database, tmp_path: Path) -> None:
    evidence_id = analyzed(database, tmp_path)
    service = DetectionService(database, LOW)
    assert not service.report(evidence_id).examined

    summary = service.run(evidence_id)
    assert summary.findings == 1 and summary.by_severity == {"informational": 1}
    report = service.report(evidence_id)
    assert report.examined and report.skipped_rules == ()
    [finding] = report.findings
    assert finding.rule_id == "NET-005" and finding.evidence_total == 2
    assert [r.kind for r in service.supporting(finding.finding_id)] == ["connection"] * 2
    assert service.report(evidence_id, "medium").findings == []

    service.run(evidence_id)
    assert [f.finding_id for f in service.report(evidence_id).findings] == [finding.finding_id]
    with database.connection() as conn:
        assert StatsRepository(conn).dashboard_stats().findings == 1
    assert AuditService(database).verify().ok

    timeline = TimelineService(database)
    only = timeline.page(evidence_id, TimelineFilter(severity="informational"), 0, 50)
    assert only.total == 1 and only.entries[0].entry_type == "finding"
    assert timeline.page(evidence_id, TimelineFilter(), 0, 50).total == 5
    assert timeline.page(evidence_id, TimelineFilter(entry_type="finding"), 0, 50).total == 1
    assert "NET-005" in timeline.provenance(only.entries[0].key)[0]


def test_cancelled_detection_keeps_previous_findings(database: Database, tmp_path: Path) -> None:
    evidence_id = analyzed(database, tmp_path)
    service = DetectionService(database, LOW)
    service.run(evidence_id)
    with pytest.raises(OperationCancelled):
        service.run(evidence_id, lambda: True)
    assert len(service.report(evidence_id).findings) == 1


def test_without_zeek_only_dns_is_evaluated(database: Database, tmp_path: Path) -> None:
    evidence_id = analyzed(database, tmp_path)
    with database.connection() as conn:
        conn.execute(
            "UPDATE analysis_runs SET status = 'failed' "
            "WHERE json_extract(config_json, '$.engine') = 'zeek'"
        )
    summary = DetectionService(database, LOW).run(evidence_id)
    assert summary.findings == 0
    assert summary.skipped_rules == ("NET-001", "NET-002", "NET-004", "NET-005")


def test_nothing_to_examine(database: Database) -> None:
    assert DetectionService(database).run("nothing") is None


def test_thresholds_come_from_the_settings_file(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    path.write_text('{"detection": {"NET-004": {"min_connections": 5}}}', encoding="utf-8")
    assert load_settings(settings_file=path, env={}).detection.periodicity.min_connections == 5
    path.write_text('{"detection": {"NET-004": {"typo": 5}}}', encoding="utf-8")
    with pytest.raises(ConfigError, match="typo"):
        load_settings(settings_file=path, env={})
