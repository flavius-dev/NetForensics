from __future__ import annotations

from pathlib import Path

import pytest

from capture_factory import pcap_bytes
from netforensics.app.bootstrap import bootstrap
from netforensics.core.errors import OperationCancelled
from netforensics.core.models import CaseStatus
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
    qtbot.waitUntil(lambda: _idle(evidence))
    assert evidence.table.rowCount() == 1
    assert "Imported sample.pcap" in evidence.status_label.text()
    assert window.dashboard.cards["evidence_files"].value_label.text() == "1"

    evidence.table.selectRow(0)
    evidence.verify_selected()
    qtbot.waitUntil(lambda: _idle(evidence))
    assert "matches" in evidence.status_label.text()

    capture.write_bytes(pcap_bytes(packets=2))
    evidence.verify_selected()
    qtbot.waitUntil(lambda: _idle(evidence))
    assert "INTEGRITY PROBLEM (mismatch)" in evidence.status_label.text()
    assert evidence.table.item(0, 4).text() == "MISMATCH"

    _show(window, "audit")
    audit = window.audit_view
    assert audit.table.rowCount() == 4
    audit.start_verification()
    qtbot.waitUntil(lambda: _idle(audit))
    assert "Chain consistent: 4 entries" in audit.result_label.text()


def test_import_error_is_shown(qtbot, window: MainWindow, tmp_path: Path) -> None:
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"not a capture")
    window.cases_view.create_case("c")
    window.evidence_view.start_import(bad)
    qtbot.waitUntil(lambda: _idle(window.evidence_view))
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
