"""Chronological reading of the events and connections of given runs.

Zeek records linked ``exact`` or ``strong`` to a TShark event are not listed
again: that row shows both sources. Probabilistic pairs stay separate.
"""

# Only constants of this module are interpolated into SQL; values are parameters.
# ruff: noqa: S608

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass

CONNECTION = "connection"
CONNECTION_FAILURE = "connection_failure"
FINDING = "finding"
# TCP states in which Zeek saw an attempt but no established connection.
FAILED_STATES = ("S0", "REJ", "RSTOS0", "SH")

_FAILED = "(protocol = 'tcp' AND conn_state IN ('S0', 'REJ', 'RSTOS0', 'SH'))"
_CONNECTION_TYPE = f"CASE WHEN {_FAILED} THEN '{CONNECTION_FAILURE}' ELSE '{CONNECTION}' END"
_MERGED = "('exact', 'strong')"


@dataclass(frozen=True, slots=True)
class TimelineFilter:
    start_ns: int | None = None
    end_ns: int | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    protocol: str | None = None
    entry_type: str | None = None
    severity: str | None = None
    """Only findings have a severity, so setting it hides everything else."""


@dataclass(frozen=True, slots=True)
class TimelineEntry:
    key: str
    """Event ID, ``c:<connection_id>`` or ``f:<finding_id>``."""
    ts_ns: int
    entry_type: str
    src_ip: str | None
    src_port: int | None
    dst_ip: str | None
    dst_port: int | None
    protocol: str | None
    description: str | None
    source: str
    frame_number: int | None
    correlation: str
    """Best method linking this row to another source; ``none`` if unlinked."""


def _where(filters: TimelineFilter, time_column: str, type_column: str) -> tuple[str, list]:
    conditions = {
        f"{time_column} >= ?": filters.start_ns,
        f"{time_column} <= ?": filters.end_ns,
        "src_ip = ?": filters.src_ip,
        "dst_ip = ?": filters.dst_ip,
        "upper(protocol) = upper(?)": filters.protocol,
        f"{type_column} = ?": filters.entry_type,
    }
    used = {condition: value for condition, value in conditions.items() if value is not None}
    return "".join(f" AND {condition}" for condition in used), list(used.values())


def _best(column: str, other: str) -> str:
    return (
        f"SELECT method, {other} AS other FROM correlations c WHERE c.{column} = e.event_id "
        "ORDER BY CASE method WHEN 'exact' THEN 0 WHEN 'strong' THEN 1 ELSE 2 END LIMIT 1"
    )


class TimelineRepository:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def _arms(
        self, runs: dict[str, str], filters: TimelineFilter
    ) -> list[tuple[str, str, str, list]]:
        """``(select list, FROM/WHERE, time column, parameters)`` per run and table."""
        arms = self._finding_arm(runs, filters)
        if filters.severity is not None:
            return arms
        for engine, run_id in runs.items():
            where, values = _where(filters, "ts_ns", "event_type")
            merged = (
                " AND NOT EXISTS (SELECT 1 FROM correlations m WHERE m.zeek_event_id = "
                f"e.event_id AND m.method IN {_MERGED})"
                if engine == "zeek"
                else ""
            )
            record = _best("tshark_event_id", "zeek_event_id")
            frame = _best("zeek_event_id", "tshark_event_id")
            method = f"(SELECT method FROM ({record if engine == 'tshark' else frame}))"
            both = (
                "CASE WHEN EXISTS (SELECT 1 FROM correlations m WHERE m.tshark_event_id = "
                f"e.event_id AND m.zeek_event_id IS NOT NULL AND m.method IN {_MERGED}) "
                "THEN 'TShark + Zeek' ELSE 'TShark' END"
                if engine == "tshark"
                else "'Zeek'"
            )
            select = (
                "event_id AS key, ts_ns, event_type AS entry_type, src_ip, src_port, dst_ip, "
                f"dst_port, protocol, description, {both} AS source, frame_number, "
                f"COALESCE({method}, 'none') AS correlation"
            )
            source = f"FROM events e WHERE run_id = ?{where}{merged}"
            arms.append((select, source, "ts_ns", [run_id, *values]))
            if engine == "zeek":
                where, values = _where(filters, "ts_start_ns", _CONNECTION_TYPE)
                select = (
                    "'c:' || connection_id AS key, ts_start_ns AS ts_ns, "
                    f"{_CONNECTION_TYPE} AS entry_type, src_ip, src_port, dst_ip, dst_port, "
                    "protocol, trim(coalesce(service, '') || ' ' || coalesce(conn_state, '')) "
                    "AS description, 'Zeek' AS source, NULL AS frame_number, "
                    "COALESCE((SELECT method FROM correlations c WHERE c.connection_id = "
                    "k.connection_id ORDER BY CASE method WHEN 'strong' THEN 0 ELSE 1 END "
                    "LIMIT 1), 'none') AS correlation"
                )
                source = f"FROM connections k WHERE run_id = ?{where}"
                arms.append((select, source, "ts_start_ns", [run_id, *values]))
        return arms

    def _finding_arm(
        self, runs: dict[str, str], filters: TimelineFilter
    ) -> list[tuple[str, str, str, list]]:
        if not runs:
            return []
        where, values = _where(filters, "ts_first_ns", f"'{FINDING}'")
        if filters.severity is not None:
            where += " AND severity = ?"
            values.append(filters.severity)
        select = (
            f"'f:' || finding_id AS key, ts_first_ns AS ts_ns, '{FINDING}' AS entry_type, "
            "src_ip, NULL AS src_port, dst_ip, NULL AS dst_port, protocol, "
            "rule_id || ' [' || severity || '] ' || title AS description, "
            "'NetForensics' AS source, NULL AS frame_number, 'none' AS correlation"
        )
        marks = ", ".join("?" * len(runs))
        source = f"FROM findings WHERE run_id IN ({marks}){where}"
        return [(select, source, "ts_first_ns", [*runs.values(), *values])]

    def count(self, runs: dict[str, str], filters: TimelineFilter) -> int:
        total = 0
        for _select, source, _time, values in self._arms(runs, filters):
            total += self._conn.execute(f"SELECT COUNT(*) {source}", values).fetchone()[0]
        return total

    def page(
        self, runs: dict[str, str], filters: TimelineFilter, offset: int, limit: int
    ) -> list[TimelineEntry]:
        return list(self.iterate(runs, filters, limit, offset))

    def iterate(
        self, runs: dict[str, str], filters: TimelineFilter, limit: int = -1, offset: int = 0
    ) -> Iterator[TimelineEntry]:
        """Entries in time order, streamed. A negative limit means all of them."""
        arms = self._arms(runs, filters)
        if not arms:
            return
        sql = " UNION ALL ".join(f"SELECT {select} {source}" for select, source, _, _ in arms)
        values = [value for arm in arms for value in arm[3]]
        sql += " ORDER BY ts_ns, key LIMIT ? OFFSET ?"
        for row in self._conn.execute(sql, [*values, limit, offset]):
            yield TimelineEntry(**dict(row))
