"""Events of one protocol from the completed runs, with their linked Zeek details.

The same rule as the timeline: a Zeek record linked ``exact`` or ``strong`` to a
TShark event is not listed again; its details are shown on that row.
"""

# Only constants of this module are interpolated into SQL; values are parameters.
# ruff: noqa: S608

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass

from netforensics.core.filters import RecordFilter
from netforensics.storage.repositories.filtering import like_pattern, where

_MERGED = "('exact', 'strong')"


@dataclass(frozen=True, slots=True)
class ProtocolRecord:
    event_id: str
    ts_ns: int
    event_type: str
    source_engine: str
    src_ip: str | None
    src_port: int | None
    dst_ip: str | None
    dst_port: int | None
    frame_number: int | None
    details_json: str
    zeek_json: str | None
    """Details of the merged Zeek record, for a TShark row."""


class ProtocolRepository:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def _arms(
        self, runs: dict[str, str], event_types: Sequence[str], filters: RecordFilter
    ) -> list[tuple[str, str, list]]:
        """``(select list, FROM/WHERE, parameters)`` for each run."""
        search = None if filters.search is None else like_pattern(filters.search)
        conditions, values = where(
            (
                (filters.ip, "(e.src_ip = ? OR e.dst_ip = ?)"),
                (filters.start_ns, "e.ts_ns >= ?"),
                (filters.end_ns, "e.ts_ns <= ?"),
                (search, "e.description LIKE ? ESCAPE '\\'"),
            )
        )
        marks = ", ".join("?" * len(event_types))
        arms = []
        for engine, run_id in runs.items():
            zeek_json, merged = "NULL", ""
            if engine == "tshark":
                zeek_json = (
                    "(SELECT z.details_json FROM correlations c JOIN events z "
                    "ON z.event_id = c.zeek_event_id WHERE c.tshark_event_id = e.event_id "
                    f"AND c.method IN {_MERGED} LIMIT 1)"
                )
            else:
                merged = (
                    " AND NOT EXISTS (SELECT 1 FROM correlations c WHERE c.zeek_event_id = "
                    f"e.event_id AND c.method IN {_MERGED})"
                )
            select = (
                "e.event_id, e.ts_ns, e.event_type, e.source_engine, e.src_ip, e.src_port, "
                "e.dst_ip, e.dst_port, e.frame_number, e.details_json, "
                f"{zeek_json} AS zeek_json"
            )
            source = (
                f"FROM events e WHERE e.run_id = ? AND e.event_type IN ({marks})"
                f"{conditions}{merged}"
            )
            arms.append((select, source, [run_id, *event_types, *values]))
        return arms

    def count(self, runs: dict[str, str], event_types: Sequence[str], filters: RecordFilter) -> int:
        return sum(
            self._conn.execute(f"SELECT COUNT(*) {source}", values).fetchone()[0]
            for _, source, values in self._arms(runs, event_types, filters)
        )

    def page(
        self,
        runs: dict[str, str],
        event_types: Sequence[str],
        filters: RecordFilter,
        offset: int,
        limit: int,
    ) -> list[ProtocolRecord]:
        arms = self._arms(runs, event_types, filters)
        if not arms:
            return []
        sql = " UNION ALL ".join(f"SELECT {select} {source}" for select, source, _ in arms)
        values = [value for _, _, arm_values in arms for value in arm_values]
        rows = self._conn.execute(
            f"{sql} ORDER BY ts_ns, event_id LIMIT ? OFFSET ?", (*values, limit, offset)
        )
        return [ProtocolRecord(**dict(row)) for row in rows]

    def top_values(
        self, run_id: str, event_type: str, key: str, limit: int = 8
    ) -> list[tuple[str, int]]:
        """Most frequent values of one detail field over the whole run."""
        rows = self._conn.execute(
            "SELECT json_extract(details_json, ?) AS value, COUNT(*) AS n FROM events "
            "WHERE run_id = ? AND event_type = ? GROUP BY value HAVING value IS NOT NULL "
            "ORDER BY n DESC, value LIMIT ?",
            (f"$.{key}", run_id, event_type, limit),
        )
        return [(str(row["value"]), row["n"]) for row in rows]

    def certificates(self, run_id: str) -> dict[str, str]:
        """``{fingerprint: details_json}`` of the certificates Zeek saw."""
        rows = self._conn.execute(
            "SELECT json_extract(details_json, '$.fingerprint') AS fp, details_json "
            "FROM events WHERE run_id = ? AND event_type = 'certificate'",
            (run_id,),
        )
        return {row["fp"]: row["details_json"] for row in rows if row["fp"]}
