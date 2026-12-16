"""Read-only aggregate queries used by the dashboard."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field

SEVERITY_LEVELS: tuple[str, ...] = ("informational", "low", "medium", "high", "critical")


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
        for row in self._conn.execute("SELECT severity, COUNT(*) FROM findings GROUP BY severity"):
            by_severity[row[0]] = int(row[1])

        last = self._conn.execute(
            "SELECT MAX(COALESCE(finished_at_utc, started_at_utc)) FROM analysis_runs"
        ).fetchone()[0]

        return DashboardStats(
            cases=self._count("SELECT COUNT(*) FROM cases"),
            evidence_files=self._count("SELECT COUNT(*) FROM evidence"),
            packets=self._count("SELECT COUNT(*) FROM packets"),
            connections=self._count("SELECT COUNT(*) FROM connections"),
            dns_queries=self._count("SELECT COUNT(*) FROM events WHERE event_type = 'dns_query'"),
            findings=sum(by_severity.values()),
            findings_by_severity=by_severity,
            last_analysis_utc=last,
        )
