"""Clean up after a previous session that ended without finishing its work.

Only safe while no other instance uses the data folder, so the application
holds a lock before calling this. Only folders the application itself names
are removed; anything else in those places is left alone.
"""

from __future__ import annotations

import logging
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

from netforensics.core.models import utc_now
from netforensics.logging_setup import LOGGER_NAME
from netforensics.storage.database import Database
from netforensics.storage.repositories.audit_repository import AuditRepository

logger = logging.getLogger(LOGGER_NAME)

INTERRUPTED = "Interrupted: the application closed before the analysis finished."
_WORK_FOLDER = re.compile(r"(tshark|zeek|report)-\w+")
_PARTIAL_REPORT = re.compile(r"\.partial-[0-9a-f]{32}")


@dataclass(frozen=True, slots=True)
class RecoverySummary:
    runs: int
    folders: int
    failed_removals: int
    """Folders that could not be removed; they may still hold extracted metadata."""


def _close_runs(database: Database) -> int:
    with database.connection() as conn, database.transaction(conn):
        rows = conn.execute(
            "SELECT run_id, case_id, evidence_id FROM analysis_runs "
            "WHERE status IN ('pending', 'running')"
        ).fetchall()
        for row in rows:
            conn.execute(
                "UPDATE analysis_runs SET status = 'failed', finished_at_utc = ?, "
                "error_message = ? WHERE run_id = ?",
                (utc_now(), INTERRUPTED, row["run_id"]),
            )
            AuditRepository(conn).append(
                "analysis.interrupted",
                "analysis_run",
                row["run_id"],
                {"case_id": row["case_id"], "evidence_id": row["evidence_id"]},
            )
    return len(rows)


def _leftovers(temp_dir: Path, reports_dir: Path) -> list[Path]:
    candidates = [
        *((path, _WORK_FOLDER) for path in temp_dir.glob("*")),
        *((path, _PARTIAL_REPORT) for path in reports_dir.glob("*/.partial-*")),
    ]
    return [
        path
        for path, pattern in candidates
        if pattern.fullmatch(path.name) and path.is_dir() and not path.is_symlink()
    ]


def recover(database: Database, temp_dir: Path, reports_dir: Path) -> RecoverySummary:
    runs = _close_runs(database)
    removed = failed = 0
    for folder in _leftovers(temp_dir, reports_dir):
        shutil.rmtree(folder, ignore_errors=True)
        if folder.exists():
            failed += 1
        else:
            removed += 1
    summary = RecoverySummary(runs, removed, failed)
    if runs or removed or failed:
        logger.warning(
            "Cleaned up after an interrupted session",
            extra={"runs": runs, "folders": removed, "failed_removals": failed},
        )
    return summary
