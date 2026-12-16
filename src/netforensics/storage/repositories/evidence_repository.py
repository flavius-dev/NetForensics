"""Persistence of evidence metadata (never file contents)."""

from __future__ import annotations

import sqlite3

from netforensics.core.models import CaptureFormat, Evidence, VerificationStatus

_COLUMNS = (
    "evidence_id, case_id, original_path, file_name, file_size_bytes, file_format, "
    "sha256_at_import, imported_at_utc, last_verified_at_utc, last_verification_status, notes"
)


def _to_evidence(row: sqlite3.Row) -> Evidence:
    values = dict(row)
    values["file_format"] = CaptureFormat(values["file_format"])
    values["last_verification_status"] = VerificationStatus(values["last_verification_status"])
    return Evidence(**values)


class EvidenceRepository:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def insert(self, item: Evidence) -> None:
        self._conn.execute(
            f"INSERT INTO evidence ({_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",  # noqa: S608
            (
                item.evidence_id,
                item.case_id,
                item.original_path,
                item.file_name,
                item.file_size_bytes,
                item.file_format,
                item.sha256_at_import,
                item.imported_at_utc,
                item.last_verified_at_utc,
                item.last_verification_status,
                item.notes,
            ),
        )

    def record_verification(
        self, evidence_id: str, status: VerificationStatus, verified_at_utc: str
    ) -> None:
        self._conn.execute(
            "UPDATE evidence SET last_verification_status = ?, last_verified_at_utc = ? "
            "WHERE evidence_id = ?",
            (status, verified_at_utc, evidence_id),
        )

    def get(self, evidence_id: str) -> Evidence | None:
        row = self._conn.execute(
            f"SELECT {_COLUMNS} FROM evidence WHERE evidence_id = ?",  # noqa: S608
            (evidence_id,),
        ).fetchone()
        return None if row is None else _to_evidence(row)

    def find_by_hash(self, case_id: str, sha256: str) -> Evidence | None:
        row = self._conn.execute(
            f"SELECT {_COLUMNS} FROM evidence WHERE case_id = ? AND sha256_at_import = ?",  # noqa: S608
            (case_id, sha256),
        ).fetchone()
        return None if row is None else _to_evidence(row)

    def list_for_case(self, case_id: str) -> list[Evidence]:
        sql = f"SELECT {_COLUMNS} FROM evidence WHERE case_id = ? ORDER BY imported_at_utc, rowid"  # noqa: S608
        return [_to_evidence(row) for row in self._conn.execute(sql, (case_id,))]
