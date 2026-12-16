"""Counts over one analysis run, for reports."""

# Only constants of this module are interpolated into SQL.
# ruff: noqa: S608

from __future__ import annotations

import sqlite3

TOP_LIMIT = 15


class ReportRepository:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def _pairs(self, sql: str, value: str) -> list[list[object]]:
        return [[row[0], row[1]] for row in self._conn.execute(sql, (value,))]

    def packet_totals(self, run_id: str) -> dict[str, object]:
        row = self._conn.execute(
            "SELECT COUNT(*), SUM(frame_length), MIN(ts_ns), MAX(ts_ns) FROM packets "
            "WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        return {"packets": row[0], "bytes": row[1] or 0, "first_ns": row[2], "last_ns": row[3]}

    def packet_protocols(self, run_id: str) -> list[list[object]]:
        return self._pairs(
            "SELECT protocol, COUNT(*) AS n FROM packets WHERE run_id = ? "
            f"AND protocol IS NOT NULL GROUP BY protocol ORDER BY n DESC, 1 LIMIT {TOP_LIMIT}",
            run_id,
        )

    def connection_count(self, run_id: str) -> int:
        sql = "SELECT COUNT(*) FROM connections WHERE run_id = ?"
        return self._conn.execute(sql, (run_id,)).fetchone()[0]

    def top_addresses(self, run_id: str, column: str) -> list[list[object]]:
        """Addresses with the most connections; ``column`` is ``src_ip`` or ``dst_ip``."""
        if column not in ("src_ip", "dst_ip"):
            raise ValueError(column)
        return self._pairs(
            f"SELECT {column}, COUNT(*) AS n FROM connections WHERE run_id = ? "
            f"AND {column} IS NOT NULL GROUP BY 1 ORDER BY n DESC, 1 LIMIT {TOP_LIMIT}",
            run_id,
        )

    def event_types(self, run_id: str) -> list[list[object]]:
        return self._pairs(
            "SELECT event_type, COUNT(*) FROM events WHERE run_id = ? GROUP BY 1 ORDER BY 1",
            run_id,
        )

    def correlation_methods(self, zeek_run_id: str) -> list[list[object]]:
        return self._pairs(
            "SELECT method, COUNT(*) FROM correlations WHERE zeek_run_id = ? GROUP BY 1 ORDER BY 1",
            zeek_run_id,
        )
