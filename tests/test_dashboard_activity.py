from __future__ import annotations

import sys
from pathlib import Path

import pytest
from PySide6.QtCore import QPointF

from capture_factory import pcap_bytes
from netforensics.core.activity import BINS, Activity, ActivityService, CaseOverview
from netforensics.core.analysis import AnalysisService
from netforensics.core.cases import CaseService
from netforensics.core.detection.service import DetectionService
from netforensics.core.engines.tshark import TShark
from netforensics.core.evidence.service import EvidenceService
from netforensics.desktop.views.dashboard_view import DashboardView
from netforensics.desktop.widgets.activity_chart import ActivityChart
from netforensics.storage.database import Database
from netforensics.storage.repositories.finding_repository import Finding
from netforensics.storage.repositories.stats_repository import DashboardStats

_SECOND = 1_000_000_000


def _finding(rule_id: str = "NET-002", severity: str = "medium") -> Finding:
    values = {name: None for name in Finding.__dataclass_fields__}
    values |= {
        "finding_id": f"id-{rule_id}",
        "rule_id": rule_id,
        "title": "<b>a name from a capture</b>",
        "severity": severity,
        "ts_first_ns": 10 * _SECOND,
        "ts_last_ns": 20 * _SECOND,
    }
    return Finding(**values)


@pytest.mark.gui
def test_chart_marks_findings_where_they_happened(qtbot) -> None:
    chart = ActivityChart()
    qtbot.addWidget(chart)
    chart.resize(600, 300)
    finding = _finding()
    chart.set_activity(Activity(0, _SECOND, (1,) * 60), [finding])
    chart.grab()  # paints, which places the marks

    [(area, marked)] = chart._marks
    assert marked is finding
    assert chart.finding_at(area.center()) is finding
    assert chart.finding_at(QPointF(5, 5)) is None


@pytest.mark.gui
def test_label_of_a_full_width_finding_stays_on_screen(qtbot) -> None:
    chart = ActivityChart()
    qtbot.addWidget(chart)
    chart.resize(600, 300)
    # Spans the whole chart, so there is no room on either side of it.
    chart.set_activity(Activity(10 * _SECOND, _SECOND // 6, (1,) * 60), [_finding()])
    chart.grab()

    [(area, _)] = chart._marks
    assert area.left() >= 0
    assert area.right() <= chart.width()


@pytest.mark.gui
def test_chart_without_data_paints_nothing(qtbot) -> None:
    chart = ActivityChart()
    qtbot.addWidget(chart)
    chart.set_activity(None, [])
    chart.grab()
    assert not chart._marks


@pytest.mark.gui
def test_dashboard_without_a_case_offers_the_first_step(qtbot) -> None:
    view = DashboardView(DashboardStats, lambda _case, _evidence: CaseOverview())
    qtbot.addWidget(view)
    qtbot.waitUntil(lambda: not view.busy, timeout=30_000)
    assert view.panel_stack.currentIndex() == 0
    assert view.start_button.text() == "Go to Cases"
    with qtbot.waitSignal(view.section_requested) as signal:
        view.start_button.click()
    assert signal.args == ["cases"]
    view.shutdown()


def test_overview_counts_every_packet_once(database: Database, tmp_path: Path) -> None:
    case = CaseService(database).create("case")
    capture = tmp_path / "a.pcap"
    capture.write_bytes(pcap_bytes(packets=3))
    evidence = EvidenceService(database)
    item = evidence.import_evidence(case.case_id, capture)
    service = ActivityService(database, evidence, DetectionService(database))

    before = service.overview(case.case_id)
    assert (before.evidence_id, before.activity) == (item.evidence_id, None)

    fake = Path(__file__).with_name("fake_tshark.py")
    AnalysisService(
        database, tmp_path / "temp", tool_factory=lambda: TShark([sys.executable, str(fake), "ok"])
    ).analyze(item.evidence_id)

    activity = service.overview(case.case_id, "unknown-id").activity
    assert activity is not None
    assert len(activity.counts) == BINS
    assert sum(activity.counts) == 3
    assert activity.counts[0] >= 1
    assert activity.bin_ns > 0


def test_overview_of_an_empty_case(database: Database) -> None:
    case = CaseService(database).create("case")
    service = ActivityService(database, EvidenceService(database), DetectionService(database))
    assert service.overview(case.case_id) == CaseOverview()
