"""Read-only aggregate queries used by the dashboard."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field

SEVERITY_LEVELS: tuple[str, ...] = ("informational", "low", "medium", "high", "critical")


# Re-analyzing evidence must not double the counts, and incomplete runs are not
# counted: only the latest completed run of each engine for each evidence item contributes.
_LATEST_RUNS = (
    "SELECT run_id FROM (SELECT run_id, ROW_NUMBER() OVER ("
    "PARTITION BY evidence_id, json_extract(config_json, '$.engine') "
    "ORDER BY finished_at_utc DESC, rowid DESC) AS age "
    "FROM analysis_runs WHERE status = 'completed') WHERE age = 1"
)


@dataclass(frozen=True, slots=True)
class DashboardStats:
    cases: int = 0
    evidence_files: int = 0
    packets: int = 0
    connections: int = 0
    dns_queries: int = 0
    findings: int = 0
    findings_by_severity: dict[str, int] = field(
        default_factory=lambda: dict.fromkeys(SEVERITY_LEVELS, 0)
    )
    last_analysis_utc: str | None = None


class StatsRepository:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def _count(self, sql: str) -> int:
        return int(self._conn.execute(sql).fetchone()[0])

    def dashboard_stats(self) -> DashboardStats:
        by_severity = dict.fromkeys(SEVERITY_LEVELS, 0)
        in_latest = f"run_id IN ({_LATEST_RUNS})"
        for row in self._conn.execute(
            f"SELECT severity, COUNT(*) FROM findings WHERE {in_latest} GROUP BY severity"  # noqa: S608
        ):
            by_severity[row[0]] = int(row[1])

        last = self._conn.execute(
            "SELECT MAX(COALESCE(finished_at_utc, started_at_utc)) FROM analysis_runs"
        ).fetchone()[0]

        return DashboardStats(
            cases=self._count("SELECT COUNT(*) FROM cases"),
            evidence_files=self._count("SELECT COUNT(*) FROM evidence"),
            packets=self._count(f"SELECT COUNT(*) FROM packets WHERE {in_latest}"),  # noqa: S608
            connections=self._count(f"SELECT COUNT(*) FROM connections WHERE {in_latest}"),  # noqa: S608
            dns_queries=self._count(
                f"SELECT COUNT(*) FROM events WHERE event_type = 'dns_query' AND {in_latest}"  # noqa: S608
            ),
            findings=sum(by_severity.values()),
            findings_by_severity=by_severity,
            last_analysis_utc=last,
        )
