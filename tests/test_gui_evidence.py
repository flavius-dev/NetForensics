from __future__ import annotations

import sys
from pathlib import Path

import pytest

from capture_factory import pcap_bytes
from netforensics.app.bootstrap import bootstrap
from netforensics.config.detection import parse_thresholds
from netforensics.core.engines.tshark import TShark
from netforensics.core.engines.zeek import Zeek
from netforensics.core.errors import OperationCancelled
from netforensics.core.models import CaseStatus
from netforensics.core.navigation import Target
from netforensics.desktop.dialogs.case_dialog import CaseDialog
from netforensics.desktop.windows.main_window import SECTIONS, MainWindow
from netforensics.desktop.workers.task import BackgroundTask

pytestmark = pytest.mark.gui


@pytest.fixture
def window(qtbot, isolated_env: dict[str, str]) -> MainWindow:
    main = MainWindow(bootstrap(env=isolated_env))
    qtbot.addWidget(main)
    yield main
    main.close()


def _show(window: MainWindow, key: str) -> None:
    window.navigation.setCurrentRow([s.key for s in SECTIONS].index(key))


def _idle(view) -> None:
    assert not view.busy


def test_case_import_verify_and_audit_flow(qtbot, window: MainWindow, tmp_path: Path) -> None:
    capture = tmp_path / "sample.pcap"
    capture.write_bytes(pcap_bytes())
    evidence = window.evidence_view
    assert not evidence.import_button.isEnabled()

    window.cases_view.create_case("Lab case")
    assert "Lab case" in window.dashboard.active_case_label.text()
    assert evidence.import_button.isEnabled()

    evidence.start_import(capture)
    qtbot.waitUntil(lambda: _idle(evidence), timeout=30_000)
    assert evidence.table.rowCount() == 1
    assert "Imported sample.pcap" in evidence.status_label.text()
    qtbot.waitUntil(
        lambda: window.dashboard.cards["evidence_files"].value_label.text() == "1", timeout=30_000
    )

    evidence.table.selectRow(0)
    evidence.verify_selected()
    qtbot.waitUntil(lambda: _idle(evidence), timeout=30_000)
    assert "matches" in evidence.status_label.text()

    capture.write_bytes(pcap_bytes(packets=2))
    evidence.verify_selected()
    qtbot.waitUntil(lambda: _idle(evidence), timeout=30_000)
    assert "INTEGRITY PROBLEM (mismatch)" in evidence.status_label.text()
    assert evidence.table.item(0, 4).text() == "MISMATCH"

    _show(window, "audit")
    audit = window.audit_view
    assert audit.table.rowCount() == 4
    audit.start_verification()
    qtbot.waitUntil(lambda: _idle(audit), timeout=30_000)
    assert "Chain consistent: 4 entries" in audit.result_label.text()


def test_import_error_is_shown(qtbot, window: MainWindow, tmp_path: Path) -> None:
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"not a capture")
    window.cases_view.create_case("c")
    window.evidence_view.start_import(bad)
    qtbot.waitUntil(lambda: _idle(window.evidence_view), timeout=30_000)
    assert "Not a PCAP" in window.evidence_view.status_label.text()
    assert window.evidence_view.table.rowCount() == 0


def test_closing_the_active_case_disables_import(window: MainWindow) -> None:
    cases = window.cases_view
    cases.create_case("c")
    cases.set_selected_status(CaseStatus.CLOSED)
    assert not window.evidence_view.import_button.isEnabled()
    assert not cases.edit_button.isEnabled()
    assert cases.reopen_button.isEnabled()


def test_case_dialog_requires_a_name(qtbot) -> None:
    dialog = CaseDialog()
    qtbot.addWidget(dialog)
    assert not dialog.ok_button.isEnabled()
    dialog.name_edit.setText("x")
    assert dialog.ok_button.isEnabled()


def test_task_reports_cancellation(qtbot) -> None:
    def work(progress, is_cancelled) -> None:
        if is_cancelled():
            raise OperationCancelled("stop")

    task = BackgroundTask(work)
    task.cancel()
    with qtbot.waitSignal(task.signals.cancelled):
        task.run()


def test_analyze_and_browse_packets(qtbot, window: MainWindow, tmp_path: Path) -> None:
    fake = Path(__file__).with_name("fake_tshark.py")
    # Replace the tool only; everything else is the real application wiring.
    window.evidence_view._analysis._tool_factory = lambda: TShark(
        [sys.executable, str(fake), "crash"]
    )
    zeek = Path(__file__).with_name("fake_zeek.py")
    window.evidence_view._analysis._zeek_factory = lambda: Zeek([sys.executable, str(zeek), "ok"])
    capture = tmp_path / "sample.pcap"
    capture.write_bytes(pcap_bytes(packets=3))
    window.cases_view.create_case("c")
    evidence = window.evidence_view
    evidence.start_import(capture)
    qtbot.waitUntil(lambda: _idle(evidence), timeout=30_000)
    evidence.table.selectRow(0)
    evidence.analyze_selected()
    qtbot.waitUntil(lambda: _idle(evidence), timeout=30_000)
    assert "FAILED and is incomplete (3 packets, 0 protocol events)" in evidence.status_label.text()

    _show(window, "packets")
    packets = window.packets_view
    qtbot.waitUntil(lambda: _idle(packets), timeout=30_000)
    assert packets.table.rowCount() == 3
    assert "INCOMPLETE" in packets.run_label.text()
    assert not packets.next_button.isEnabled()
    packets.table.selectRow(1)
    assert "Frame 2" in packets.details_label.text()

    assert "Zeek analysis complete: 2 connections" in evidence.status_label.text()
    packets.filters.edits["frame"].setText("2")
    packets.show_page(0)
    qtbot.waitUntil(lambda: _idle(packets), timeout=30_000)
    assert packets.table.rowCount() == 1
    assert "matching the filters" in packets.run_label.text()
    packets.filters.edits["ip"].setText("nonsense")
    packets.show_page(0)
    assert "Not an IP address" in packets.run_label.text()

    _show(window, "connections")
    connections = window.connections_view
    qtbot.waitUntil(lambda: _idle(connections), timeout=30_000)
    assert connections.table.rowCount() == 2
    connections.table.selectRow(0)
    assert "dns_transaction" in connections.details_label.text()

    _show(window, "dns")
    dns = window.protocol_views["dns"]
    qtbot.waitUntil(lambda: _idle(dns), timeout=30_000)
    assert dns.table.rowCount() == 1
    assert "Most queried names" in dns.summary_label.text()
    dns.table.selectRow(0)
    assert dns.details_label.text()

    _show(window, "timeline")
    timeline = window.timeline_view
    qtbot.waitUntil(lambda: _idle(timeline), timeout=30_000)
    # TShark failed here, so only Zeek's complete run is on the timeline.
    assert "from zeek" in timeline.status_label.text()
    assert timeline.table.rowCount() == 4
    timeline.filter_edits["src"].setText("nonsense")
    timeline.load(0)
    qtbot.waitUntil(lambda: _idle(timeline), timeout=30_000)
    assert "Not an IP address" in timeline.status_label.text()
    timeline.filter_edits["src"].setText("")
    timeline.type_combo.setCurrentIndex(timeline.type_combo.findData("connection"))
    timeline.load(0)
    qtbot.waitUntil(lambda: _idle(timeline), timeout=30_000)
    assert timeline.table.rowCount() == 2
    timeline.table.selectRow(0)
    assert "zeek record" in timeline.details_label.text()

    _show(window, "findings")
    findings = window.findings_view
    assert "No rule matched" in findings.status_label.text()
    findings._detection.thresholds = parse_thresholds({"NET-005": {"min_connections": 2}})
    findings.run_detection()
    qtbot.waitUntil(lambda: _idle(findings), timeout=30_000)
    assert findings.table.rowCount() == 1
    findings.table.selectRow(0)
    assert "Limitations:" in findings.details.toPlainText()
    assert "Supporting records (2 of 2 shown)" in findings.details.toPlainText()

    findings.open(Target("findings", "", "none", findings.evidence_combo.currentData()))
    assert "0 of 1 findings shown" in findings.status_label.text()
    findings.show_all_button.click()
    assert findings.table.rowCount() == 1
    findings.table.selectRow(0)

    # Finding -> its connections, shown alone until asked otherwise.
    [to_connections] = [b for b in findings.navigation_bar.buttons if "connection" in b.text()]
    to_connections.click()
    assert window.stack.currentWidget() is connections
    qtbot.waitUntil(lambda: _idle(connections), timeout=30_000)
    assert connections.table.rowCount() == 2
    assert "Showing only records linked to" in connections.restriction_label.text()
    connections.table.selectRow(0)
    # TShark failed, so there is no complete packet list to jump to.
    assert connections.navigation_bar.buttons == []
    connections.show_all_button.click()
    qtbot.waitUntil(lambda: _idle(connections), timeout=30_000)
    assert connections.restriction_label.text() == ""


def test_jump_from_connection_to_its_packets(qtbot, window: MainWindow, tmp_path: Path) -> None:
    fakes = Path(__file__).parent
    analysis = window.evidence_view._analysis
    analysis._tool_factory = lambda: TShark([sys.executable, str(fakes / "fake_tshark.py"), "ok"])
    analysis._zeek_factory = lambda: Zeek([sys.executable, str(fakes / "fake_zeek.py"), "ok"])
    capture = tmp_path / "sample.pcap"
    capture.write_bytes(pcap_bytes(packets=3))
    window.cases_view.create_case("c")
    evidence = window.evidence_view
    evidence.start_import(capture)
    qtbot.waitUntil(lambda: _idle(evidence), timeout=30_000)
    evidence.table.selectRow(0)
    evidence.analyze_selected()
    qtbot.waitUntil(lambda: _idle(evidence), timeout=30_000)

    _show(window, "connections")
    connections = window.connections_view
    qtbot.waitUntil(lambda: _idle(connections), timeout=30_000)
    connections.table.selectRow(0)
    [to_packets] = connections.navigation_bar.buttons
    to_packets.click()
    packets = window.packets_view
    assert window.stack.currentWidget() is packets
    qtbot.waitUntil(lambda: _idle(packets), timeout=30_000)
    # The fake frames carry no addresses, so none belongs to the connection.
    assert "packets of connection" in packets.restriction_label.text()
    assert packets.table.rowCount() == 0
    packets.show_all_button.click()
    qtbot.waitUntil(lambda: _idle(packets), timeout=30_000)
    assert packets.table.rowCount() == 3 and packets.restriction_label.text() == ""
