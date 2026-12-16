"""Persistence of investigation cases."""

from __future__ import annotations

import sqlite3

from netforensics.core.models import Case, CaseStatus

_COLUMNS = "case_id, name, description, analyst, status, created_at_utc, updated_at_utc"


def _to_case(row: sqlite3.Row) -> Case:
    values = dict(row)
    values["status"] = CaseStatus(values["status"])
    return Case(**values)


class CaseRepository:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def insert(self, case: Case) -> None:
        self._conn.execute(
            f"INSERT INTO cases ({_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?)",  # noqa: S608
            (
                case.case_id,
                case.name,
                case.description,
                case.analyst,
                case.status,
                case.created_at_utc,
                case.updated_at_utc,
            ),
        )

    def update(self, case: Case) -> None:
        self._conn.execute(
            "UPDATE cases SET name = ?, description = ?, analyst = ?, status = ?, "
            "updated_at_utc = ? WHERE case_id = ?",
            (
                case.name,
                case.description,
                case.analyst,
                case.status,
                case.updated_at_utc,
                case.case_id,
            ),
        )

    def get(self, case_id: str) -> Case | None:
        row = self._conn.execute(
            f"SELECT {_COLUMNS} FROM cases WHERE case_id = ?",  # noqa: S608
            (case_id,),
        ).fetchone()
        return None if row is None else _to_case(row)

    def list_all(self) -> list[Case]:
        sql = f"SELECT {_COLUMNS} FROM cases ORDER BY created_at_utc DESC, rowid DESC"  # noqa: S608
        return [_to_case(row) for row in self._conn.execute(sql)]
