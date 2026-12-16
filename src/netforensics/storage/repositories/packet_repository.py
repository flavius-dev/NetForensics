"""Persistence of packet metadata."""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from dataclasses import fields
from operator import attrgetter

from netforensics.core.models import Packet

_NAMES = tuple(f.name for f in fields(Packet))
_COLUMNS = ", ".join(_NAMES)
_VALUES = attrgetter(*_NAMES)


class PacketRepository:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def insert_many(self, run_id: str, evidence_id: str, packets: Sequence[Packet]) -> None:
        marks = ", ".join("?" * (len(_NAMES) + 2))
        self._conn.executemany(
            f"INSERT INTO packets (run_id, evidence_id, {_COLUMNS}) VALUES ({marks})",  # noqa: S608
            ((run_id, evidence_id, *_VALUES(packet)) for packet in packets),
        )

    def page(self, run_id: str, first_frame: int, limit: int) -> list[Packet]:
        sql = (
            f"SELECT {_COLUMNS} FROM packets WHERE run_id = ? AND frame_number >= ? "  # noqa: S608
            "ORDER BY frame_number LIMIT ?"
        )
        rows = self._conn.execute(sql, (run_id, first_frame, limit))
        return [Packet(**dict(row)) for row in rows]

    def last_frame(self, run_id: str) -> int:
        """Highest stored frame; frames are stored from 1 without gaps."""
        row = self._conn.execute(
            "SELECT MAX(frame_number) FROM packets WHERE run_id = ?", (run_id,)
        ).fetchone()
        return int(row[0] or 0)

    def delete_run(self, run_id: str) -> None:
        self._conn.execute("DELETE FROM packets WHERE run_id = ?", (run_id,))
