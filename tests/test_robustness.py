"""Interrupted sessions, a second instance, old databases and hostile files."""

from __future__ import annotations

import random
import sqlite3
from pathlib import Path

import pytest

import capture_factory as cf
from netforensics.app.instance import lock_data_dir
from netforensics.core.analysis import AnalysisService
from netforensics.core.audit import AuditService
from netforensics.core.cases import CaseService
from netforensics.core.detection.service import DetectionService
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.models import RunStatus
from netforensics.core.navigation import Target
from netforensics.core.recovery import INTERRUPTED, recover
from netforensics.desktop.views.common import NavigationBar
from netforensics.reporting.paths import without_folders
from netforensics.storage.database import Database, discover_migrations
from netforensics.storage.repositories.run_repository import RunRepository
from test_timeline import analyzed
from test_tshark_integration import _installed as tshark_installed
from test_zeek_integration import _available as zeek_available


def test_interrupted_session_is_closed_and_cleaned(database: Database, tmp_path: Path) -> None:
    evidence_id = analyzed(database, tmp_path)
    with database.connection() as conn:
        conn.execute("UPDATE analysis_runs SET status = 'running', finished_at_utc = NULL")
    temp, reports = tmp_path / "temp", tmp_path / "reports"
    leftovers = [temp / "zeek-ab12", temp / "tshark-cd34", reports / "c" / f".partial-{'0' * 32}"]
    kept = [temp / "notes", temp / "zeek-ab12.bak", reports / "c" / "20260101T000000Z"]
    for folder in leftovers + kept:
        (folder / "inner").mkdir(parents=True)
    (temp / "tshark-file").write_text("not a folder")

    summary = recover(database, temp, reports)

    assert (summary.runs, summary.folders, summary.failed_removals) == (2, 3, 0)
    assert not any(folder.exists() for folder in leftovers)
    assert all(folder.exists() for folder in kept) and (temp / "tshark-file").exists()
    with database.connection() as conn:
        runs = RunRepository(conn).list_for_evidence(evidence_id)
    assert {(run.status, run.error_message) for run in runs} == {(RunStatus.FAILED, INTERRUPTED)}
    actions = [entry.action for entry in AuditService(database).recent()]
    assert actions.count("analysis.interrupted") == 2
    assert AuditService(database).verify().ok
    assert recover(database, temp, reports).runs == 0


def test_one_instance_per_data_folder(tmp_path: Path) -> None:
    first = lock_data_dir(tmp_path)
    assert first is not None
    assert lock_data_dir(tmp_path) is None
    first.unlock()
    assert lock_data_dir(tmp_path) is not None


def test_database_from_an_older_version_keeps_its_data(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    old = sqlite3.connect(path, isolation_level=None)
    for migration in discover_migrations()[:2]:
        old.executescript(f"{migration.sql}\nPRAGMA user_version = {migration.version};")
    now = "2026-01-01T00:00:00.000000Z"
    old.execute(
        "INSERT INTO cases (case_id, name, created_at_utc, updated_at_utc) VALUES "
        "('c', 'Old case', ?, ?)",
        (now, now),
    )
    old.execute(
        "INSERT INTO evidence (evidence_id, case_id, original_path, file_name, file_size_bytes, "
        "file_format, sha256_at_import, imported_at_utc) VALUES "
        "('e', 'c', 'x.pcap', 'x.pcap', 1, 'pcap', ?, ?)",
        ("0" * 64, now),
    )
    old.close()

    version = Database(path).migrate()

    assert version == discover_migrations()[-1].version
    database = Database(path)
    assert [case.name for case in CaseService(database).list_all()] == ["Old case"]
    assert [e.file_name for e in EvidenceService(database).list_for_case("c")] == ["x.pcap"]
    assert not DetectionService(database).report("e").examined


def test_folder_names_are_removed_from_messages() -> None:
    evidence = Path.home() / "cases" / "Client X" / "a.pcap"
    message = f"cannot open {evidence} or {evidence.as_posix()}; profile {Path.home()}"

    cleaned = without_folders(message, evidence)

    assert cleaned == "cannot open a.pcap or a.pcap; profile ~"
    assert without_folders(None, evidence) is None


def test_tooltips_do_not_render_markup(qtbot) -> None:
    bar = NavigationBar()
    qtbot.addWidget(bar)

    bar.set_targets([Target("findings", "Show", "<img src=x> name", "e")])

    assert bar.buttons[0].toolTip() == "<qt>&lt;img src=x&gt; name</qt>"


@pytest.mark.skipif(
    not (tshark_installed() and zeek_available()), reason="TShark and Zeek are needed"
)
@pytest.mark.parametrize("seed", [1, 2])
def test_damaged_traffic_does_not_break_analysis(
    database: Database, tmp_path: Path, seed: int
) -> None:
    """Frames with random bytes changed or cut off: any outcome but a crash."""
    source = random.Random(seed)
    base = [cf.dns_query(b"a.example.test"), cf.dns_response(b"a.example.test"), cf.icmp_echo()]
    base += cf.tcp_exchange(
        40000, 80, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n"
    )
    base.append(cf.tls_client_hello(b"a.example.test"))
    frames = []
    for _ in range(300):
        frame = bytearray(source.choice(base))
        for _ in range(source.randrange(1, 12)):
            frame[source.randrange(12, len(frame))] = source.randrange(256)
        frames.append(bytes(frame[: source.randrange(14, len(frame) + 1)]))
    capture = tmp_path / "damaged.pcap"
    capture.write_bytes(cf.capture_of(*frames))
    case = CaseService(database).create("case")
    item = EvidenceService(database).import_evidence(case.case_id, capture)

    results, _ = AnalysisService(database, tmp_path / "temp").analyze_and_correlate(
        item.evidence_id
    )
    DetectionService(database).run(item.evidence_id)

    assert [r.status for r in results] == [RunStatus.COMPLETED] * 2
    assert list((tmp_path / "temp").iterdir()) == []
