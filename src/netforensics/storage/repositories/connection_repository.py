"""Persistence of connections."""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from dataclasses import fields
from operator import attrgetter

from netforensics.core.filters import RecordFilter
from netforensics.core.models import Connection
from netforensics.storage.repositories.filtering import where

_NAMES = tuple(f.name for f in fields(Connection) if f.name != "connection_id")
_COLUMNS = ", ".join(_NAMES)
_VALUES = attrgetter(*_NAMES)


def _conditions(filters: RecordFilter) -> tuple[str, list[object]]:
    sql, values = where(
        (
            (filters.ip, "(+src_ip = ? OR +dst_ip = ?)"),
            (filters.port, "(src_port = ? OR dst_port = ?)"),
            (filters.protocol, "upper(protocol) = upper(?)"),
            (filters.service, "upper(service) = upper(?)"),
            (filters.state, "upper(conn_state) = upper(?)"),
            (filters.start_ns, "ts_start_ns >= ?"),
            (filters.end_ns, "ts_start_ns <= ?"),
            (
                filters.finding_id,
                "connection_id IN (SELECT connection_id FROM finding_evidence "
                "WHERE finding_id = ?)",
            ),
        )
    )
    if filters.ids is not None:
        sql += f" AND connection_id IN ({', '.join('?' * len(filters.ids))})"
        values += filters.ids
    return sql, values


class ConnectionRepository:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def insert_many(
        self, run_id: str, evidence_id: str, items: Sequence[Connection]
    ) -> dict[str, int]:
        """Insert and return ``{zeek_uid: connection_id}``."""
        marks = ", ".join("?" * (len(_NAMES) + 3))
        sql = (
            f"INSERT INTO connections (run_id, evidence_id, source_engine, {_COLUMNS}) "  # noqa: S608
            f"VALUES ({marks})"
        )
        ids: dict[str, int] = {}
        for item in items:
            cursor = self._conn.execute(sql, (run_id, evidence_id, "zeek", *_VALUES(item)))
            if item.zeek_uid is not None:
                ids[item.zeek_uid] = cursor.lastrowid
        return ids

    def page(self, run_id: str, filters: RecordFilter, offset: int, limit: int) -> list[Connection]:
        sql, values = _conditions(filters)
        rows = self._conn.execute(
            f"SELECT {_COLUMNS}, connection_id FROM connections WHERE run_id = ?{sql} "  # noqa: S608
            "ORDER BY ts_start_ns, connection_id LIMIT ? OFFSET ?",
            (run_id, *values, limit, offset),
        )
        return [Connection(**dict(row)) for row in rows]

    def count(self, run_id: str, filters: RecordFilter) -> int:
        sql, values = _conditions(filters)
        row = self._conn.execute(
            f"SELECT COUNT(*) FROM connections WHERE run_id = ?{sql}",  # noqa: S608
            (run_id, *values),
        ).fetchone()
        return int(row[0])

    def delete_run(self, run_id: str) -> None:
        """Delete the run's events first; they refer to connections."""
        self._conn.execute("DELETE FROM connections WHERE run_id = ?", (run_id,))
