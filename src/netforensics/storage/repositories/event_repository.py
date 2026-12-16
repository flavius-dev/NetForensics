"""Persistence of protocol events.

Event IDs are ``<run_id>:<frame>:<n>``: reproducible for the same input, and
the events of one frame are a primary-key range.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from dataclasses import fields
from operator import attrgetter

from netforensics.core.models import Event

_NAMES = tuple(f.name for f in fields(Event))
_COLUMNS = ", ".join(_NAMES)
_VALUES = attrgetter(*_NAMES)


class EventRepository:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def insert_many(
        self,
        run_id: str,
        evidence_id: str,
        events: Sequence[Event],
        source_engine: str = "tshark",
        first_index: int = 0,
    ) -> None:
        """``events`` of one frame must be in the same call.

        Events without a frame are numbered from ``first_index`` within the run.
        """
        marks = ", ".join("?" * (len(_NAMES) + 5))
        per_frame: dict[int, int] = {}
        rows = []
        for position, event in enumerate(events, start=first_index):
            if event.frame_number is None:
                event_id = f"{run_id}:-:{position}"
            else:
                index = per_frame.get(event.frame_number, 0)
                per_frame[event.frame_number] = index + 1
                event_id = f"{run_id}:{event.frame_number}:{index}"
            rows.append((event_id, run_id, evidence_id, source_engine, "none", *_VALUES(event)))
        self._conn.executemany(
            "INSERT INTO events (event_id, run_id, evidence_id, source_engine, "  # noqa: S608
            f"correlation_method, {_COLUMNS}) VALUES ({marks})",
            rows,
        )

    def for_frame(self, run_id: str, frame_number: int) -> list[Event]:
        prefix = f"{run_id}:{frame_number}"
        sql = (
            f"SELECT {_COLUMNS} FROM events WHERE event_id >= ? AND event_id < ? "  # noqa: S608
            "ORDER BY rowid"
        )
        rows = self._conn.execute(sql, (prefix + ":", prefix + ";"))
        return [Event(**dict(row)) for row in rows]

    def for_connection(self, connection_id: int, limit: int = 50) -> list[Event]:
        sql = (
            f"SELECT {_COLUMNS} FROM events WHERE connection_id = ? "  # noqa: S608
            "ORDER BY ts_ns, rowid LIMIT ?"
        )
        rows = self._conn.execute(sql, (connection_id, limit))
        return [Event(**dict(row)) for row in rows]

    def delete_run(self, run_id: str, evidence_id: str) -> None:
        # evidence_id narrows the scan to an existing index.
        self._conn.execute(
            "DELETE FROM events WHERE evidence_id = ? AND run_id = ?", (evidence_id, run_id)
        )
