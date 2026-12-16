"""Find the records that one record can be traced to."""

# Only constants of this module are interpolated into SQL; values are parameters.
# ruff: noqa: S608

from __future__ import annotations

import sqlite3

from netforensics.storage.repositories.filtering import SAME_ENDPOINTS, both_ways


class NavigationRepository:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def _column(self, sql: str, *values: object) -> list:
        return [row[0] for row in self._conn.execute(sql, values)]

    def event(self, event_id: str) -> sqlite3.Row | None:
        return self._conn.execute(
            "SELECT event_id, run_id, evidence_id, frame_number, connection_id "
            "FROM events WHERE event_id = ?",
            (event_id,),
        ).fetchone()

    def connection(self, connection_id: int) -> sqlite3.Row | None:
        return self._conn.execute(
            "SELECT * FROM connections WHERE connection_id = ?", (connection_id,)
        ).fetchone()

    def connections_of_event(self, event_id: str) -> list[int]:
        """The event's own connection, or those linked to it or to its merged record."""
        return self._column(
            "SELECT connection_id FROM events WHERE event_id = ?1 AND connection_id IS NOT NULL "
            "UNION SELECT connection_id FROM correlations "
            "WHERE tshark_event_id = ?1 AND connection_id IS NOT NULL "
            "UNION SELECT z.connection_id FROM correlations c "
            "JOIN events z ON z.event_id = c.zeek_event_id "
            "WHERE c.tshark_event_id = ?1 AND z.connection_id IS NOT NULL",
            event_id,
        )

    def frames_linked_to_record(self, event_id: str, limit: int) -> list[tuple[int, str]]:
        """``(frame, TShark run)`` of the frames correlated to a Zeek record."""
        rows = self._conn.execute(
            "SELECT e.frame_number, e.run_id FROM correlations c "
            "JOIN events e ON e.event_id = c.tshark_event_id "
            "WHERE c.zeek_event_id = ? ORDER BY e.frame_number LIMIT ?",
            (event_id, limit),
        )
        return [(row[0], row[1]) for row in rows]

    def latest_run(self, evidence_id: str, engine: str) -> str | None:
        found = self._column(
            "SELECT run_id FROM analysis_runs WHERE evidence_id = ? AND status = 'completed' "
            "AND json_extract(config_json, '$.engine') = ? "
            "ORDER BY started_at_utc DESC, rowid DESC LIMIT 1",
            evidence_id,
            engine,
        )
        return found[0] if found else None

    def overlapping_connections(self, row: sqlite3.Row, start_ns: int, end_ns: int) -> int:
        ends = (row["src_ip"], row["src_port"], row["dst_ip"], row["dst_port"])
        return self._column(
            "SELECT COUNT(*) FROM connections WHERE run_id = ? AND connection_id != ? "
            "AND ts_start_ns <= ? AND ts_start_ns + "
            "CAST(COALESCE(duration_s, 0) * 1e9 AS INTEGER) >= ? "
            f"AND {SAME_ENDPOINTS.replace('+', '')}",
            row["run_id"],
            row["connection_id"],
            end_ns,
            start_ns,
            *both_ways(ends),
        )[0]

    def finding(self, finding_id: str) -> sqlite3.Row | None:
        return self._conn.execute(
            "SELECT finding_id, evidence_id, run_id, title, evidence_total FROM findings "
            "WHERE finding_id = ?",
            (finding_id,),
        ).fetchone()

    def has_connection_evidence(self, finding_id: str) -> bool:
        return bool(
            self._column(
                "SELECT 1 FROM finding_evidence WHERE finding_id = ? "
                "AND connection_id IS NOT NULL LIMIT 1",
                finding_id,
            )
        )

    def frames_of_finding(self, finding_id: str) -> list[tuple[int, str]]:
        """``(frame, TShark run)`` for event evidence, directly or by correlation."""
        rows = self._conn.execute(
            "SELECT e.frame_number, e.run_id FROM finding_evidence f "
            "JOIN events e ON e.event_id = f.event_id "
            "WHERE f.finding_id = ?1 AND e.frame_number IS NOT NULL "
            "UNION SELECT t.frame_number, t.run_id FROM finding_evidence f "
            "JOIN correlations c ON c.zeek_event_id = f.event_id "
            "JOIN events t ON t.event_id = c.tshark_event_id "
            "WHERE f.finding_id = ?1 ORDER BY 1",
            (finding_id,),
        )
        return [(row[0], row[1]) for row in rows]

    def findings_of_packet(self, run_id: str, frame_number: int) -> list[str]:
        """Findings supported by the frame's events or by a connection carrying it."""
        packet = self._conn.execute(
            "SELECT evidence_id, ts_ns, src_ip, src_port, dst_ip, dst_port FROM packets "
            "WHERE run_id = ? AND frame_number = ?",
            (run_id, frame_number),
        ).fetchone()
        if packet is None:
            return []
        prefix = f"{run_id}:{frame_number}"
        events = (prefix + ":", prefix + ";")
        found = set(
            self._column(
                "SELECT finding_id FROM finding_evidence "
                "WHERE event_id >= ?1 AND event_id < ?2 "
                "UNION SELECT f.finding_id FROM correlations c "
                "JOIN finding_evidence f ON f.event_id = c.zeek_event_id "
                "WHERE c.tshark_event_id >= ?1 AND c.tshark_event_id < ?2",
                *events,
            )
        )
        zeek = self.latest_run(packet["evidence_id"], "zeek")
        if zeek and packet["src_ip"] is not None:
            ends = (packet["src_ip"], packet["src_port"], packet["dst_ip"], packet["dst_port"])
            found.update(
                self._column(
                    "SELECT f.finding_id FROM connections k JOIN finding_evidence f "
                    "ON f.connection_id = k.connection_id WHERE k.run_id = ? "
                    "AND k.ts_start_ns <= ? AND k.ts_start_ns + "
                    "CAST(COALESCE(k.duration_s, 0) * 1e9 AS INTEGER) >= ? "
                    f"AND {SAME_ENDPOINTS.replace('+', '')}",
                    zeek,
                    packet["ts_ns"] + 1000,
                    packet["ts_ns"] - 1000,
                    *both_ways(ends),
                )
            )
        return sorted(found)
