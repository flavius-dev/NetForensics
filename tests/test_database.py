from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from netforensics.storage.database import Database, DatabaseError, discover_migrations
from netforensics.storage.repositories.stats_repository import StatsRepository

EXPECTED_TABLES = {
    "cases",
    "evidence",
    "analysis_runs",
    "events",
    "packets",
    "connections",
    "findings",
    "finding_evidence",
    "audit_log",
    "correlations",
    "detection_runs",
}
NOW = "2026-01-01T00:00:00.000000Z"
HASH = "a" * 64


def insert_case_evidence_run(conn: sqlite3.Connection) -> None:
    conn.execute(
        "INSERT INTO cases (case_id, name, created_at_utc, updated_at_utc) VALUES (?,?,?,?)",
        ("c1", "Case 1", NOW, NOW),
    )
    conn.execute(
        "INSERT INTO evidence (evidence_id, case_id, original_path, file_name, file_size_bytes,"
        " file_format, sha256_at_import, imported_at_utc) VALUES (?,?,?,?,?,?,?,?)",
        ("e1", "c1", "/x/a.pcap", "a.pcap", 24, "pcap", HASH, NOW),
    )
    conn.execute(
        "INSERT INTO analysis_runs (run_id, case_id, evidence_id) VALUES (?,?,?)",
        ("r1", "c1", "e1"),
    )


def test_migrations_are_contiguous() -> None:
    migrations = discover_migrations()
    assert [m.version for m in migrations] == list(range(1, len(migrations) + 1))


def test_fresh_database_has_expected_schema(database: Database) -> None:
    with database.connection() as conn:
        tables = {
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )
        }
        assert tables == EXPECTED_TABLES
        assert Database.schema_version(conn) == len(discover_migrations())


def test_connection_pragmas(database: Database) -> None:
    with database.connection() as conn:
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


def test_migrate_is_idempotent(database: Database) -> None:
    version = database.migrate()
    assert database.migrate() == version


def test_newer_schema_is_refused(tmp_path: Path) -> None:
    db = Database(tmp_path / "future.db")
    db.migrate()
    with db.connection() as conn:
        conn.execute("PRAGMA user_version = 999")
    with pytest.raises(DatabaseError, match="newer than this application"):
        db.migrate()


def test_foreign_keys_are_enforced(database: Database) -> None:
    with database.connection() as conn, pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO evidence (evidence_id, case_id, original_path, file_name,"
            " file_size_bytes, file_format, sha256_at_import, imported_at_utc)"
            " VALUES ('e1', 'missing-case', '/x', 'x', 1, 'pcap', ?, ?)",
            (HASH, NOW),
        )


def test_referenced_case_cannot_be_deleted(database: Database) -> None:
    with database.connection() as conn:
        insert_case_evidence_run(conn)
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM cases WHERE case_id = 'c1'")


@pytest.mark.parametrize(
    ("column", "value"),
    [("file_format", "exe"), ("sha256_at_import", "short"), ("file_size_bytes", -1)],
)
def test_evidence_check_constraints(database: Database, column: str, value: object) -> None:
    row = {
        "evidence_id": "e1",
        "case_id": "c1",
        "original_path": "/x",
        "file_name": "x",
        "file_size_bytes": 1,
        "file_format": "pcap",
        "sha256_at_import": HASH,
        "imported_at_utc": NOW,
    }
    row[column] = value
    with database.connection() as conn:
        conn.execute(
            "INSERT INTO cases (case_id, name, created_at_utc, updated_at_utc)"
            " VALUES ('c1','C',?,?)",
            (NOW, NOW),
        )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                f"INSERT INTO evidence ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
                tuple(row.values()),
            )


def test_correlation_method_is_constrained(database: Database) -> None:
    with database.connection() as conn:
        insert_case_evidence_run(conn)
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO events (event_id, run_id, evidence_id, event_type, ts_ns,"
                " source_engine, correlation_method) VALUES ('ev1','r1','e1','dns_query',1,"
                " 'zeek','guessed')"
            )


def test_finding_evidence_requires_exactly_one_reference(database: Database) -> None:
    with database.connection() as conn:
        insert_case_evidence_run(conn)
        conn.execute(
            "INSERT INTO findings (finding_id, case_id, run_id, rule_id, title, severity,"
            " confidence, description, explanation, created_at_utc)"
            " VALUES ('f1','c1','r1','NET-001','t','low',0.5,'d','x',?)",
            (NOW,),
        )
        conn.execute(
            "INSERT INTO packets (packet_id, run_id, evidence_id, frame_number, ts_ns)"
            " VALUES (1, 'r1', 'e1', 1, 1)"
        )
        conn.execute(
            "INSERT INTO events (event_id, run_id, evidence_id, event_type, ts_ns, source_engine)"
            " VALUES ('ev1','r1','e1','tcp_syn',1,'tshark')"
        )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO finding_evidence (finding_id) VALUES ('f1')")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO finding_evidence (finding_id, packet_id, event_id)"
                " VALUES ('f1', 1, 'ev1')"
            )
        conn.execute("INSERT INTO finding_evidence (finding_id, packet_id) VALUES ('f1', 1)")


def test_audit_log_is_append_only(database: Database) -> None:
    with database.connection() as conn:
        conn.execute(
            "INSERT INTO audit_log (ts_utc, action, prev_hash, entry_hash) VALUES (?,?,?,?)",
            (NOW, "test", "0" * 64, HASH),
        )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE audit_log SET action = 'tampered'")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM audit_log")


def test_transaction_rolls_back_on_error(database: Database) -> None:
    with database.connection() as conn:
        with pytest.raises(RuntimeError), Database.transaction(conn):
            conn.execute(
                "INSERT INTO cases (case_id, name, created_at_utc, updated_at_utc)"
                " VALUES ('c9','C',?,?)",
                (NOW, NOW),
            )
            raise RuntimeError("boom")
        assert conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == 0


def test_transaction_commits(database: Database) -> None:
    with database.connection() as conn, Database.transaction(conn):
        insert_case_evidence_run(conn)
    with database.connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM analysis_runs").fetchone()[0] == 1


def test_dashboard_stats_on_empty_database(database: Database) -> None:
    with database.connection() as conn:
        stats = StatsRepository(conn).dashboard_stats()
    assert stats.cases == stats.packets == stats.findings == 0
    assert set(stats.findings_by_severity.values()) == {0}
    assert stats.last_analysis_utc is None


def test_dashboard_stats_counts_records(database: Database) -> None:
    with database.connection() as conn:
        insert_case_evidence_run(conn)
        conn.execute("UPDATE analysis_runs SET status = 'completed', finished_at_utc = ?", (NOW,))
        conn.execute(
            "INSERT INTO events (event_id, run_id, evidence_id, event_type, ts_ns, source_engine)"
            " VALUES ('ev1','r1','e1','dns_query',1,'zeek')"
        )
        for i, severity in enumerate(("high", "high", "low")):
            conn.execute(
                "INSERT INTO findings (finding_id, case_id, run_id, rule_id, title, severity,"
                " confidence, description, explanation, created_at_utc)"
                " VALUES (?,'c1','r1','NET-001','t',?,0.5,'d','x',?)",
                (f"f{i}", severity, NOW),
            )
        stats = StatsRepository(conn).dashboard_stats()
    assert (stats.cases, stats.evidence_files, stats.dns_queries) == (1, 1, 1)
    assert stats.findings == 3
    assert stats.findings_by_severity["high"] == 2
    assert stats.last_analysis_utc == NOW
