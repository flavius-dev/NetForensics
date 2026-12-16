"""Correlate the latest complete TShark and Zeek runs of one evidence item."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from netforensics.core.evidence.hashing import CancelCheck, never_cancelled
from netforensics.core.matching import match
from netforensics.core.models import AnalysisRun, RunStatus
from netforensics.storage.database import Database
from netforensics.storage.repositories.audit_repository import AuditRepository
from netforensics.storage.repositories.correlation_repository import CorrelationRepository
from netforensics.storage.repositories.run_repository import RunRepository


@dataclass(frozen=True, slots=True)
class CorrelationSummary:
    tshark_run_id: str
    zeek_run_id: str
    exact: int = 0
    strong: int = 0
    probabilistic: int = 0


def latest_completed(runs: list[AnalysisRun]) -> dict[str, AnalysisRun]:
    """``{engine: run}`` from runs listed newest first."""
    latest: dict[str, AnalysisRun] = {}
    for run in runs:
        if run.status is RunStatus.COMPLETED:
            latest.setdefault(run.engine, run)
    return latest


class CorrelationService:
    def __init__(self, database: Database) -> None:
        self._database = database

    def correlate(
        self, evidence_id: str, is_cancelled: CancelCheck = never_cancelled
    ) -> CorrelationSummary | None:
        """Recompute the links. ``None`` unless both engines have a complete run."""
        with self._database.connection() as conn:
            latest = latest_completed(RunRepository(conn).list_for_evidence(evidence_id))
            if "tshark" not in latest or "zeek" not in latest:
                return None
            tshark, zeek = latest["tshark"], latest["zeek"]
            repository = CorrelationRepository(conn)
            links = match(
                repository.items(tshark.run_id),
                repository.items(zeek.run_id),
                repository.spans(zeek.run_id),
                is_cancelled,
            )
            methods = Counter(link.method for link in links)
            summary = CorrelationSummary(
                tshark.run_id,
                zeek.run_id,
                methods["exact"],
                methods["strong"],
                methods["probabilistic"],
            )
            with self._database.transaction(conn):
                repository.replace(evidence_id, tshark.run_id, zeek.run_id, links)
                AuditRepository(conn).append(
                    "correlation.completed",
                    "evidence",
                    evidence_id,
                    {
                        "case_id": tshark.case_id,
                        "tshark_run_id": tshark.run_id,
                        "zeek_run_id": zeek.run_id,
                        "exact": summary.exact,
                        "strong": summary.strong,
                        "probabilistic": summary.probabilistic,
                    },
                )
        return summary
