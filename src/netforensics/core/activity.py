"""When the traffic of one evidence item happened, and where findings fall in it."""

from __future__ import annotations

from dataclasses import dataclass

from netforensics.core.detection.service import DetectionService
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.models import RunStatus
from netforensics.storage.database import Database
from netforensics.storage.repositories.finding_repository import Finding
from netforensics.storage.repositories.packet_repository import PacketRepository
from netforensics.storage.repositories.run_repository import RunRepository

BINS = 60


@dataclass(frozen=True, slots=True)
class Activity:
    """Packet counts in equal time slices of the latest complete TShark analysis."""

    start_ns: int
    bin_ns: int
    counts: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class CaseOverview:
    evidence: tuple[tuple[str, str], ...] = ()
    """``(evidence_id, file name)`` of every item in the case."""
    evidence_id: str | None = None
    activity: Activity | None = None
    findings: tuple[Finding, ...] = ()


class ActivityService:
    def __init__(
        self, database: Database, evidence: EvidenceService, detection: DetectionService
    ) -> None:
        self._database = database
        self._evidence = evidence
        self._detection = detection

    def overview(self, case_id: str, evidence_id: str | None = None) -> CaseOverview:
        """``evidence_id`` chooses the item; else the most recently listed one."""
        items = tuple((e.evidence_id, e.file_name) for e in self._evidence.list_for_case(case_id))
        if not items:
            return CaseOverview()
        known = [key for key, _ in items]
        chosen = evidence_id if evidence_id in known else known[-1]
        return CaseOverview(
            items,
            chosen,
            self._activity(chosen),
            tuple(self._detection.report(chosen).findings),
        )

    def _activity(self, evidence_id: str) -> Activity | None:
        with self._database.connection() as conn:
            runs = RunRepository(conn).list_for_evidence(evidence_id)
            complete = [r for r in runs if r.engine == "tshark" and r.status is RunStatus.COMPLETED]
            if not complete:
                return None
            histogram = PacketRepository(conn).time_histogram(complete[0].run_id, BINS)
        return None if histogram is None else Activity(*histogram)
