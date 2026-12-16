from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from capture_factory import pcap_bytes
from netforensics.config.settings import ConfigError, load_settings
from netforensics.core import analysis as analysis_module
from netforensics.core.analysis import AnalysisService
from netforensics.core.audit import AuditService
from netforensics.core.cases import CaseService
from netforensics.core.engines.tshark import TShark
from netforensics.core.engines.zeek import Zeek
from netforensics.core.engines.zeek_parser import parse_connection, parse_events, read_log
from netforensics.core.errors import OperationCancelled, ToolError
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.filters import RecordFilter
from netforensics.core.models import Evidence, RunStatus
from netforensics.storage.database import Database
from netforensics.storage.repositories.stats_repository import StatsRepository

FAKE_ZEEK = Path(__file__).with_name("fake_zeek.py")
FAKE_TSHARK = Path(__file__).with_name("fake_tshark.py")


def fake(behaviour: str, timeout_s: float = 60.0) -> Zeek:
    return Zeek([sys.executable, str(FAKE_ZEEK), behaviour], timeout_s=timeout_s)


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
        tool_factory=lambda: TShark([sys.executable, str(FAKE_TSHARK), "ok"]),
        zeek_factory=lambda: fake(behaviour),
    )


def rows(database: Database, table: str) -> int:
    with database.connection() as conn:
        return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def test_completed_zeek_run(database: Database, tmp_path: Path, item: Evidence) -> None:
    analysis = service(database, tmp_path)
    result = analysis.analyze_zeek(item.evidence_id)

    assert (result.status, result.connections, result.events) == (RunStatus.COMPLETED, 2, 2)
    (run,) = analysis.list_runs(item.evidence_id)
    assert run.engine == "zeek" and run.sha256_after == item.sha256_at_import
    assert json.loads(run.tool_versions_json)["zeek"] == "9.0.2"
    udp, icmp = analysis.connection_page(run.run_id, RecordFilter(), 0, 10)
    assert (udp.ts_start_ns, udp.dst_port, udp.service) == (1700000000000001000, 53, "dns")
    assert (udp.duration_s, udp.orig_bytes) == (0.5, 30)
    assert (icmp.src_port, icmp.dst_port) == (None, None)
    (dns,) = analysis.connection_events(udp.connection_id)
    assert (dns.event_type, dns.frame_number) == ("dns_transaction", None)
    assert AuditService(database).verify().ok
    assert list((tmp_path / "temp").iterdir()) == []


def test_secrets_are_never_stored(database: Database, tmp_path: Path, item: Evidence) -> None:
    service(database, tmp_path).analyze_zeek(item.evidence_id)
    with database.connection() as conn:
        dump = "\n".join(conn.iterdump())
    assert "http_transaction" in dump and "SECRET" not in dump


def test_both_engines_are_counted_once(database: Database, tmp_path: Path, item: Evidence) -> None:
    analysis = service(database, tmp_path)
    for _ in range(2):
        results = analysis.analyze_all(item.evidence_id)
    assert [(r.engine, r.status) for r in results] == [
        ("tshark", RunStatus.COMPLETED),
        ("zeek", RunStatus.COMPLETED),
    ]
    with database.connection() as conn:
        stats = StatsRepository(conn).dashboard_stats()
    assert (stats.packets, stats.connections, stats.dns_queries) == (3, 2, 0)


def test_missing_zeek_does_not_stop_tshark(
    database: Database, tmp_path: Path, item: Evidence
) -> None:
    analysis = AnalysisService(
        database,
        tmp_path / "temp",
        tool_factory=lambda: TShark([sys.executable, str(FAKE_TSHARK), "ok"]),
        zeek_factory=lambda: Zeek([str(tmp_path / "absent")]),
    )
    tshark, zeek = analysis.analyze_all(item.evidence_id)
    assert tshark.status is RunStatus.COMPLETED
    assert zeek.status is RunStatus.FAILED and "not run" in zeek.message
    assert [r.engine for r in analysis.list_runs(item.evidence_id)] == ["tshark"]


@pytest.mark.parametrize(("behaviour", "message"), [("crash", "code 1"), ("garbage", "conn.log")])
def test_failed_zeek_run(
    database: Database, tmp_path: Path, item: Evidence, behaviour: str, message: str
) -> None:
    result = service(database, tmp_path, behaviour).analyze_zeek(item.evidence_id)
    assert result.status is RunStatus.FAILED and message in result.message
    assert rows(database, "connections") == result.connections


def test_cancel_while_storing_removes_everything(
    database: Database, tmp_path: Path, item: Evidence, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(analysis_module, "_BATCH", 1)
    analysis = service(database, tmp_path)
    result = analysis.analyze_zeek(
        item.evidence_id, is_cancelled=lambda: rows(database, "events") > 0
    )
    assert (result.status, result.connections, result.events) == (RunStatus.CANCELLED, 0, 0)
    assert rows(database, "connections") == rows(database, "events") == 0


@pytest.mark.parametrize("cancel", [True, False])
def test_running_zeek_is_stopped(tmp_path: Path, cancel: bool) -> None:
    expected = OperationCancelled if cancel else ToolError
    zeek = fake("hang", timeout_s=30.0 if cancel else 1.0)
    (tmp_path / "a.pcap").write_bytes(b"x")
    with (
        pytest.raises(expected),
        zeek.analyze(tmp_path / "a.pcap", tmp_path / "temp", lambda: cancel),
    ):
        pass
    assert list((tmp_path / "temp").iterdir()) == []


def test_old_version_is_refused() -> None:
    with pytest.raises(ToolError, match="too old"):
        fake("old").version()


def test_missing_fields_and_logs(tmp_path: Path) -> None:
    connection = parse_connection({"ts": "1700000000.5"})
    assert connection.ts_start_ns == 1700000000500000000
    assert (connection.src_ip, connection.dst_port, connection.duration_s) == (None,) * 3
    assert list(read_log(tmp_path, "conn")) == []
    assert list(parse_events(tmp_path, lambda uid: None)) == []
    with pytest.raises(ToolError):
        parse_connection({"uid": "C1"})


def test_times_near_1970_keep_their_original_text(tmp_path: Path) -> None:
    (tmp_path / "ssl.log").write_text(
        '{"ts":77.99504400000001,"uid":"a"}\n{"ts":5e-06,"uid":"b"}\n', encoding="utf-8"
    )
    long, short = parse_events(tmp_path, lambda uid: None)

    assert (long.ts_ns, long.ts_original) == (77_995_044_000, "77.99504400000001")
    assert (short.ts_ns, short.ts_original) == (5_000, "5e-06")


def test_certificate_and_notice_records(tmp_path: Path) -> None:
    (tmp_path / "x509.log").write_text(
        '{"ts":1.0,"certificate.subject":"CN=a.test","san.dns":["a.test"]}\n', encoding="utf-8"
    )
    (tmp_path / "notice.log").write_text(
        '{"ts":2.0,"note":"SSL::Invalid","msg":"see http://h.test/?t=SECRET"}\n', encoding="utf-8"
    )
    certificate, notice = parse_events(tmp_path, lambda uid: None)
    assert "CN=a.test" in certificate.description and certificate.src_ip is None
    assert notice.event_type == "zeek_notice" and "SECRET" not in notice.details_json


@pytest.mark.parametrize(
    "variables",
    [
        {"NETFORENSICS_ZEEK_PATH": "zeek"},
        {"NETFORENSICS_ZEEK_DISTRO": "--exec"},
        {"NETFORENSICS_ZEEK_DISTRO": "a b"},
    ],
)
def test_invalid_zeek_settings(tmp_path: Path, variables: dict[str, str]) -> None:
    with pytest.raises(ConfigError):
        load_settings(env={"NETFORENSICS_CONFIG_DIR": str(tmp_path), **variables})
