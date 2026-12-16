"""Persistence of packet metadata."""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from dataclasses import fields
from operator import attrgetter

from netforensics.core.filters import RecordFilter
from netforensics.core.models import Packet
from netforensics.storage.repositories.filtering import (
    SAME_ENDPOINTS,
    both_ways,
    like_pattern,
    where,
)

_NAMES = tuple(f.name for f in fields(Packet))
_COLUMNS = ", ".join(_NAMES)
_VALUES = attrgetter(*_NAMES)


def _conditions(filters: RecordFilter) -> tuple[str, list[object]]:
    sql, values = where(
        (
            (filters.ip, "(+src_ip = ? OR +dst_ip = ?)"),
            (filters.port, "(src_port = ? OR dst_port = ?)"),
            (filters.frame, "frame_number = ?"),
            (filters.start_ns, "+ts_ns >= ?"),
            (filters.end_ns, "+ts_ns <= ?"),
        )
    )
    if filters.protocol is not None:
        # "tcp" must also find a frame whose Protocol column says HTTP.
        sql += " AND (upper(protocol) = upper(?) OR ':' || protocols || ':' LIKE ? ESCAPE '\\')"
        values += [filters.protocol, like_pattern(f":{filters.protocol.lower()}:")]
    if filters.frames is not None:
        sql += f" AND frame_number IN ({', '.join('?' * len(filters.frames))})"
        values += filters.frames
    if filters.endpoints is not None:
        *ends, start_ns, end_ns = filters.endpoints
        sql += f" AND ts_ns BETWEEN ? AND ? AND {SAME_ENDPOINTS}"
        values += [start_ns, end_ns, *both_ways(ends)]
    return sql, values


class PacketRepository:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def insert_many(self, run_id: str, evidence_id: str, packets: Sequence[Packet]) -> None:
        marks = ", ".join("?" * (len(_NAMES) + 2))
        self._conn.executemany(
            f"INSERT INTO packets (run_id, evidence_id, {_COLUMNS}) VALUES ({marks})",  # noqa: S608
            ((run_id, evidence_id, *_VALUES(packet)) for packet in packets),
        )

    def page(self, run_id: str, filters: RecordFilter, offset: int, limit: int) -> list[Packet]:
        if filters.empty:
            # Frames are stored from 1 without gaps, so the offset is a frame number.
            sql, values, offset = " AND frame_number > ?", [offset], 0
        else:
            sql, values = _conditions(filters)
        rows = self._conn.execute(
            f"SELECT {_COLUMNS} FROM packets WHERE run_id = ?{sql} "  # noqa: S608
            "ORDER BY frame_number LIMIT ? OFFSET ?",
            (run_id, *values, limit, offset),
        )
        return [Packet(**dict(row)) for row in rows]

    def count(self, run_id: str, filters: RecordFilter) -> int:
        if filters.empty:
            return self.last_frame(run_id)
        sql, values = _conditions(filters)
        row = self._conn.execute(
            f"SELECT COUNT(*) FROM packets WHERE run_id = ?{sql}",  # noqa: S608
            (run_id, *values),
        ).fetchone()
        return int(row[0])

    def last_frame(self, run_id: str) -> int:
        """Highest stored frame; frames are stored from 1 without gaps."""
        row = self._conn.execute(
            "SELECT MAX(frame_number) FROM packets WHERE run_id = ?", (run_id,)
        ).fetchone()
        return int(row[0] or 0)

    def time_histogram(self, run_id: str, bins: int) -> tuple[int, int, tuple[int, ...]] | None:
        """``(first timestamp, slice width, packets per slice)``; ``None`` without packets."""
        first, last = self._conn.execute(
            "SELECT MIN(ts_ns), MAX(ts_ns) FROM packets WHERE run_id = ?", (run_id,)
        ).fetchone()
        if first is None:
            return None
        width = (last - first) // bins + 1
        counts = [0] * bins
        for index, count in self._conn.execute(
            "SELECT (ts_ns - ?) / ?, COUNT(*) FROM packets WHERE run_id = ? GROUP BY 1",
            (first, width, run_id),
        ):
            counts[index] = count
        return first, width, tuple(counts)

    def delete_run(self, run_id: str) -> None:
        self._conn.execute("DELETE FROM packets WHERE run_id = ?", (run_id,))
