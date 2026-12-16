"""Read the inputs of the rules and store their findings."""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from dataclasses import astuple, dataclass, fields

from netforensics.core.detection.model import Conn, DnsQuery

_SEVERITY_ORDER = (
    "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
    "WHEN 'low' THEN 3 ELSE 4 END"
)


@dataclass(frozen=True, slots=True)
class Finding:
    finding_id: str
    case_id: str
    run_id: str
    evidence_id: str
    rule_id: str
    rule_version: str
    title: str
    severity: str
    confidence: float
    description: str
    explanation: str
    limitations: str
    parameters_json: str
    ts_first_ns: int
    ts_last_ns: int
    created_at_utc: str
    evidence_total: int
    src_ip: str | None
    dst_ip: str | None
    protocol: str | None


_COLUMNS = ", ".join(f.name for f in fields(Finding))


@dataclass(frozen=True, slots=True)
class DetectionRun:
    evidence_id: str
    tshark_run_id: str | None
    zeek_run_id: str | None
    thresholds_json: str
    finished_at_utc: str


@dataclass(frozen=True, slots=True)
class SupportingRecord:
    """One linked connection or event, with the frames it can be traced to."""

    kind: str
    reference: str
    ts_ns: int
    summary: str
    frames: tuple[int, ...]
    frames_note: str = ""
    """How the frames were found, when they are inferred."""

    @property
    def frames_text(self) -> str:
        if not self.frames:
            return "none linked"
        listed = ", ".join(map(str, self.frames))
        return f"{listed} ({self.frames_note})" if self.frames_note else listed


class FindingRepository:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    # -- rule inputs -------------------------------------------------------

    def connections(self, run_id: str) -> list[Conn]:
        rows = self._conn.execute(
            "SELECT connection_id, ts_start_ns, src_ip, src_port, dst_ip, dst_port, protocol, "
            "conn_state, orig_bytes FROM connections "
            "WHERE run_id = ? AND src_ip IS NOT NULL AND dst_ip IS NOT NULL",
            (run_id,),
        )
        return [Conn(*row) for row in rows]

    def dns_queries(self, run_id: str, event_type: str) -> list[DnsQuery]:
        rows = self._conn.execute(
            "SELECT event_id, ts_ns, src_ip, json_extract(details_json, '$.name') AS name, "
            "COALESCE(json_extract(details_json, '$.type'), '') AS qtype "
            "FROM events WHERE run_id = ? AND event_type = ? AND src_ip IS NOT NULL",
            (run_id, event_type),
        )
        return [DnsQuery(*row) for row in rows if row["name"]]

    # -- findings ----------------------------------------------------------

    def delete_for_evidence(self, evidence_id: str) -> None:
        self._conn.execute(
            "DELETE FROM finding_evidence WHERE finding_id IN "
            "(SELECT finding_id FROM findings WHERE evidence_id = ?)",
            (evidence_id,),
        )
        self._conn.execute("DELETE FROM findings WHERE evidence_id = ?", (evidence_id,))

    def insert(self, finding: Finding, evidence: Sequence[str | int]) -> None:
        marks = ", ".join("?" * len(fields(Finding)))
        self._conn.execute(
            f"INSERT INTO findings ({_COLUMNS}) VALUES ({marks})",  # noqa: S608
            astuple(finding),
        )
        self._conn.executemany(
            "INSERT INTO finding_evidence (finding_id, connection_id, event_id) VALUES (?, ?, ?)",
            (
                (finding.finding_id, ref, None)
                if isinstance(ref, int)
                else (finding.finding_id, None, ref)
                for ref in evidence
            ),
        )

    def save_run(self, run: DetectionRun) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO detection_runs VALUES (?, ?, ?, ?, ?)", astuple(run)
        )

    def last_run(self, evidence_id: str) -> DetectionRun | None:
        row = self._conn.execute(
            "SELECT * FROM detection_runs WHERE evidence_id = ?", (evidence_id,)
        ).fetchone()
        return None if row is None else DetectionRun(*row)

    def list(
        self, run_ids: Sequence[str], severity: str | None = None, limit: int = 1000
    ) -> list[Finding]:
        """Findings based on these runs, most severe first."""
        marks = ", ".join("?" * len(run_ids))
        sql = f"SELECT {_COLUMNS} FROM findings WHERE run_id IN ({marks})"  # noqa: S608
        values: list[object] = list(run_ids)
        if severity:
            sql += " AND severity = ?"
            values.append(severity)
        sql += f" ORDER BY {_SEVERITY_ORDER}, ts_first_ns, finding_id LIMIT ?"
        return [Finding(**dict(row)) for row in self._conn.execute(sql, [*values, limit])]

    def get(self, finding_id: str) -> Finding | None:
        row = self._conn.execute(
            f"SELECT {_COLUMNS} FROM findings WHERE finding_id = ?",  # noqa: S608
            (finding_id,),
        ).fetchone()
        return None if row is None else Finding(**dict(row))

    def supporting(self, finding_id: str, limit: int) -> list[SupportingRecord]:
        rows = self._conn.execute(
            "SELECT connection_id, event_id FROM finding_evidence WHERE finding_id = ? "
            "ORDER BY link_id LIMIT ?",
            (finding_id, limit),
        ).fetchall()
        return [
            self._connection(row["connection_id"])
            if row["event_id"] is None
            else self._event(row["event_id"])
            for row in rows
        ]

    def _frames(self, sql: str, value: object) -> tuple[int, ...]:
        return tuple(row[0] for row in self._conn.execute(sql, (value,)))

    def _connection(self, connection_id: int) -> SupportingRecord:
        row = self._conn.execute(
            "SELECT * FROM connections WHERE connection_id = ?", (connection_id,)
        ).fetchone()
        frames, note = self._connection_frames(row)
        source = f"{row['src_ip']}:{row['src_port']}"
        target = f"{row['dst_ip']}:{row['dst_port']}"
        summary = f"{source} -> {target} {row['protocol']} {row['conn_state'] or ''}".strip()
        return SupportingRecord(
            "connection", str(connection_id), row["ts_start_ns"], summary, frames, note
        )

    def _connection_frames(self, row: sqlite3.Row) -> tuple[tuple[int, ...], str]:
        """Frames with the connection's endpoints inside its time span (inferred).

        TShark gives no connection identity here, so this is matched on addresses,
        ports and time, and said to be ambiguous if connections overlap.
        """
        run = self._conn.execute(
            "SELECT d.tshark_run_id FROM detection_runs d JOIN analysis_runs r "
            "ON r.evidence_id = d.evidence_id WHERE r.run_id = ?",
            (row["run_id"],),
        ).fetchone()
        if run is None or run[0] is None:
            return (), "no TShark analysis"
        start = row["ts_start_ns"] - 1000
        end = row["ts_start_ns"] + int((row["duration_s"] or 0) * 1e9) + 1000
        ends = (row["src_ip"], row["src_port"], row["dst_ip"], row["dst_port"])
        both_ways = (*ends, *ends[2:], *ends[:2])
        # The unary plus keeps SQLite on the time index: one host can own most frames.
        same_endpoints = (
            "((+src_ip = ? AND src_port IS ? AND +dst_ip = ? AND dst_port IS ?) OR "
            "(+src_ip = ? AND src_port IS ? AND +dst_ip = ? AND dst_port IS ?))"
        )
        frames = tuple(
            found[0]
            for found in self._conn.execute(
                "SELECT frame_number FROM packets WHERE +run_id = ? AND ts_ns BETWEEN ? AND ? "  # noqa: S608
                f"AND {same_endpoints} ORDER BY ts_ns, frame_number LIMIT 10",
                (run[0], start, end, *both_ways),
            )
        )
        others = self._conn.execute(
            "SELECT COUNT(*) FROM connections WHERE run_id = ? AND connection_id != ? "  # noqa: S608
            "AND ts_start_ns <= ? AND ts_start_ns + CAST(COALESCE(duration_s, 0) * 1e9 AS "
            f"INTEGER) >= ? AND {same_endpoints.replace('+', '')}",
            (row["run_id"], row["connection_id"], end, start, *both_ways),
        ).fetchone()[0]
        if others:
            return frames, "ambiguous: other connections share these endpoints at that time"
        return frames, "matched by endpoints and time"

    def _event(self, event_id: str) -> SupportingRecord:
        row = self._conn.execute(
            "SELECT ts_ns, description, frame_number FROM events WHERE event_id = ?", (event_id,)
        ).fetchone()
        if row["frame_number"] is not None:
            frames: tuple[int, ...] = (row["frame_number"],)
        else:
            frames = self._frames(
                "SELECT e.frame_number FROM correlations c "
                "JOIN events e ON e.event_id = c.tshark_event_id WHERE c.zeek_event_id = ? "
                "ORDER BY e.frame_number LIMIT 10",
                event_id,
            )
        return SupportingRecord("event", event_id, row["ts_ns"], row["description"], frames)
