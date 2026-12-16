"""Read the matching inputs of two runs and store the resulting links."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass, fields
from operator import attrgetter

from netforensics.core.matching import Item, Link, Span

_NAMES = tuple(f.name for f in fields(Link))
_VALUES = attrgetter(*_NAMES)


@dataclass(frozen=True, slots=True)
class StoredLink:
    link: Link
    frame_number: int | None
    description: str
    """Description of the record at the other end (empty for connections)."""


class CorrelationRepository:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def items(self, run_id: str) -> list[Item]:
        rows = self._conn.execute(
            "SELECT event_id, event_type, ts_ns, src_ip, src_port, dst_ip, dst_port, "
            "details_json, connection_id FROM events WHERE run_id = ?",
            (run_id,),
        )
        return [
            Item(
                *tuple(row)[:7],
                values=json.loads(row["details_json"]),
                connection_id=row["connection_id"],
            )
            for row in rows
        ]

    def spans(self, run_id: str) -> list[Span]:
        rows = self._conn.execute(
            "SELECT connection_id, ts_start_ns, duration_s, src_ip, src_port, dst_ip, dst_port "
            "FROM connections WHERE run_id = ?",
            (run_id,),
        )
        return [
            Span(
                row[0],
                row[1],
                row[1] + int((row[2] or 0.0) * 1e9),
                row[3],
                row[4],
                row[5],
                row[6],
            )
            for row in rows
        ]

    def replace(
        self, evidence_id: str, tshark_run_id: str, zeek_run_id: str, links: Sequence[Link]
    ) -> None:
        self._conn.execute("DELETE FROM correlations WHERE evidence_id = ?", (evidence_id,))
        marks = ", ".join("?" * (len(_NAMES) + 3))
        self._conn.executemany(
            "INSERT INTO correlations (evidence_id, tshark_run_id, zeek_run_id, "  # noqa: S608
            f"{', '.join(_NAMES)}) VALUES ({marks})",
            ((evidence_id, tshark_run_id, zeek_run_id, *_VALUES(link)) for link in links),
        )

    def _links(self, column: str, value: object, other: str, limit: int) -> list[StoredLink]:
        sql = (
            f"SELECT {', '.join('c.' + n for n in _NAMES)}, t.frame_number, "  # noqa: S608
            f"o.description AS other FROM correlations c "
            "JOIN events t ON t.event_id = c.tshark_event_id "
            f"LEFT JOIN events o ON o.event_id = c.{other} "
            f"WHERE c.{column} = ? ORDER BY c.correlation_id LIMIT ?"
        )
        return [
            StoredLink(Link(*tuple(row)[: len(_NAMES)]), row["frame_number"], row["other"] or "")
            for row in self._conn.execute(sql, (value, limit))
        ]

    def for_event(self, event_id: str, limit: int = 25) -> list[StoredLink]:
        return self._links("tshark_event_id", event_id, "zeek_event_id", limit) + self._links(
            "zeek_event_id", event_id, "tshark_event_id", limit
        )

    def for_connection(self, connection_id: int, limit: int = 25) -> list[StoredLink]:
        return self._links("connection_id", connection_id, "tshark_event_id", limit)
