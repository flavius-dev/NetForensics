from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

import pytest
from PySide6.QtCore import Qt

from netforensics.core.cases import CaseService
from netforensics.core.detection.service import DetectionService
from netforensics.core.errors import NetForensicsError, OperationCancelled, ValidationError
from netforensics.core.evidence.service import EvidenceService
from netforensics.desktop.pdf_process import PdfProcessRenderer
from netforensics.desktop.pdf_report import build_document, render_pdf
from netforensics.desktop.views.reports_view import ReportsView
from netforensics.reporting.service import ReportService
from netforensics.storage.database import Database
from test_timeline import analyzed


def prepared(database: Database, tmp_path: Path, qtbot) -> tuple[ReportsView, str]:
    evidence_id = analyzed(database, tmp_path)
    DetectionService(database).run(evidence_id)
    [case] = CaseService(database).list_all()
    renderer = PdfProcessRenderer(tmp_path / "temp")
    reports = ReportService(database, tmp_path / "reports", renderer)
    view = ReportsView(EvidenceService(database), reports)
    qtbot.addWidget(view)
    view.set_case(case)
    return view, case.case_id


def test_view_writes_all_formats(database: Database, tmp_path: Path, qtbot) -> None:
    view, _ = prepared(database, tmp_path, qtbot)
    assert view.generate_button.isEnabled() and view.open_button.isHidden()
    view.statement_edit.setPlainText("Reviewed by the analyst.")

    view.generate_button.click()
    qtbot.waitUntil(lambda: not view.busy, timeout=30_000)

    folder = view.last_directory
    assert folder is not None, view.status_label.text()
    pdf = (folder / "report.pdf").read_bytes()
    assert pdf.startswith(b"%PDF") and pdf.rstrip().endswith(b"%%EOF")
    manifest = json.loads((folder / "manifest.json").read_text("ascii"))
    hashes = {entry["name"]: entry["sha256"] for entry in manifest["files"]}
    assert set(hashes) == {"report.html", "report.json", "report.pdf"}
    assert hashes["report.pdf"] == hashlib.sha256(pdf).hexdigest()
    assert "Reviewed by the analyst." in (folder / "report.html").read_text("utf-8")
    assert "WARNING" not in view.status_label.text() and not view.open_button.isHidden()


def test_view_warns_about_a_changed_file(database: Database, tmp_path: Path, qtbot) -> None:
    view, _ = prepared(database, tmp_path, qtbot)
    with (tmp_path / "a.pcap").open("ab") as stream:
        stream.write(b"changed")
    view.format_boxes["pdf"].setChecked(False)

    view.generate()
    qtbot.waitUntil(lambda: not view.busy, timeout=30_000)

    assert "integrity not confirmed for a.pcap (mismatch)" in view.status_label.text()


def test_view_needs_evidence_and_a_format(database: Database, tmp_path: Path, qtbot) -> None:
    view, _ = prepared(database, tmp_path, qtbot)
    view.evidence_list.item(0).setCheckState(Qt.CheckState.Unchecked)
    assert not view.generate_button.isEnabled()
    view.refresh()
    assert view.chosen_evidence() == []
    view.evidence_list.item(0).setCheckState(Qt.CheckState.Checked)
    for box in view.format_boxes.values():
        box.setChecked(False)
    assert not view.generate_button.isEnabled()
    view.statement_edit.setPlainText("about this case")
    view.set_case(None)
    assert view.statement_edit.toPlainText() == "" and view.evidence_list.count() == 0


def test_pdf_cancel_and_missing_renderer(database: Database, tmp_path: Path, qtbot) -> None:
    _, case_id = prepared(database, tmp_path, qtbot)
    reports = tmp_path / "reports"

    def stop(*_: object) -> None:
        render_pdf("<p>x</p>", _[1], "f", lambda *a: None, lambda: True)

    with pytest.raises(OperationCancelled):
        ReportService(database, reports, stop).generate(case_id)
    assert not list(reports.rglob("*.*"))
    with pytest.raises(ValidationError):
        ReportService(database, reports).generate(case_id)


def test_long_values_stay_on_the_page(qtbot) -> None:
    long = "a" * 600
    page = f"<table width='100%'><tr><td>Name</td><td>{long}</td></tr></table>"

    document = build_document(page, 700, 500)

    assert document.size().width() <= 700


SLOW = [sys.executable, "-c", "import time; print('1 9', flush=True); time.sleep(60)"]


@pytest.mark.parametrize("cancel", [True, False])
def test_pdf_process_is_stopped(tmp_path: Path, cancel: bool) -> None:
    renderer = PdfProcessRenderer(tmp_path / "temp", SLOW, timeout_s=60 if cancel else 1)
    seen: list[tuple[int, int]] = []
    expected = OperationCancelled if cancel else NetForensicsError
    started = time.monotonic()

    with pytest.raises(expected):
        renderer(
            "<p>x</p>",
            tmp_path / "a.pdf",
            "f",
            lambda done, total: seen.append((done, total)),
            lambda: cancel and bool(seen),
        )

    assert seen == [(1, 9)] and time.monotonic() - started < 30
    assert list((tmp_path / "temp").iterdir()) == []


def test_pdf_process_failure_is_reported(tmp_path: Path) -> None:
    failing = [sys.executable, "-c", "raise SystemExit('no printer')"]
    renderer = PdfProcessRenderer(tmp_path / "temp", failing)

    with pytest.raises(NetForensicsError, match="no printer"):
        renderer("<p>x</p>", tmp_path / "a.pdf", "f", lambda *a: None, lambda: False)
