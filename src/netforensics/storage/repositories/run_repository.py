"""Persistence of analysis runs."""

from __future__ import annotations

import sqlite3

from netforensics.core.models import AnalysisRun, RunStatus

_COLUMNS = (
    "run_id, case_id, evidence_id, status, started_at_utc, finished_at_utc, config_json, "
    "tool_versions_json, sha256_before, sha256_after, error_message"
)


def _to_run(row: sqlite3.Row) -> AnalysisRun:
    values = dict(row)
    values["status"] = RunStatus(values["status"])
    return AnalysisRun(**values)


class RunRepository:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def insert(self, run: AnalysisRun) -> None:
        self._conn.execute(
            f"INSERT INTO analysis_runs ({_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",  # noqa: S608
            (
                run.run_id,
                run.case_id,
                run.evidence_id,
                run.status,
                run.started_at_utc,
                run.finished_at_utc,
                run.config_json,
                run.tool_versions_json,
                run.sha256_before,
                run.sha256_after,
                run.error_message,
            ),
        )

    def finish(self, run: AnalysisRun) -> None:
        self._conn.execute(
            "UPDATE analysis_runs SET status = ?, finished_at_utc = ?, sha256_before = ?, "
            "sha256_after = ?, error_message = ? WHERE run_id = ?",
            (
                run.status,
                run.finished_at_utc,
                run.sha256_before,
                run.sha256_after,
                run.error_message,
                run.run_id,
            ),
        )

    def list_for_evidence(self, evidence_id: str) -> list[AnalysisRun]:
        """Newest first."""
        sql = (
            f"SELECT {_COLUMNS} FROM analysis_runs WHERE evidence_id = ? "  # noqa: S608
            "ORDER BY started_at_utc DESC, rowid DESC"
        )
        return [_to_run(row) for row in self._conn.execute(sql, (evidence_id,))]
