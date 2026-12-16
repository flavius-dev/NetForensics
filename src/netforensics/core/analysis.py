"""Run TShark and Zeek over registered evidence and store what they report.

Each engine gets its own run, so a failure of one never invalidates the other.
A run is ``completed`` only if its engine succeeded and the file hashed the
same before and after. A ``failed`` run keeps what was extracted and is
incomplete. A ``cancelled`` run keeps no results.
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from netforensics.config.settings import DEFAULT_ZEEK_PATH
from netforensics.core.cases import require_open_case
from netforensics.core.correlation import CorrelationService, CorrelationSummary
from netforensics.core.engines.tshark import TShark, find_tshark
from netforensics.core.engines.tshark_parser import parse_line
from netforensics.core.engines.zeek import ARGUMENTS, REDEFS, Zeek, locate_zeek
from netforensics.core.engines.zeek_parser import parse_connection, parse_events, read_log
from netforensics.core.errors import (
    FileChangedError,
    NetForensicsError,
    NotFoundError,
    OperationCancelled,
    ToolError,
)
from netforensics.core.evidence.hashing import (
    CancelCheck,
    ProgressCallback,
    digest_file,
    never_cancelled,
    no_progress,
)
from netforensics.core.filters import RecordFilter
from netforensics.core.models import (
    AnalysisRun,
    Connection,
    Event,
    Evidence,
    Packet,
    RunStatus,
    VerificationStatus,
    utc_now,
)
from netforensics.logging_setup import LOGGER_NAME
from netforensics.storage.database import Database
from netforensics.storage.repositories.audit_repository import AuditRepository
from netforensics.storage.repositories.connection_repository import ConnectionRepository
from netforensics.storage.repositories.event_repository import EventRepository
from netforensics.storage.repositories.evidence_repository import EvidenceRepository
from netforensics.storage.repositories.packet_repository import PacketRepository
from netforensics.storage.repositories.run_repository import RunRepository

logger = logging.getLogger(LOGGER_NAME)

_BATCH = 2000
_PERMILLE = 1000


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    run_id: str
    status: RunStatus
    packets: int
    events: int
    message: str | None = None
    engine: str = "tshark"
    connections: int = 0


@dataclass(slots=True)
class _Counts:
    packets: int = 0
    events: int = 0
    bytes: int = 0
    connections: int = 0


class _IntegrityProblem(NetForensicsError):
    pass


_Extract = Callable[[AnalysisRun, Evidence, _Counts, ProgressCallback, CancelCheck], None]


class AnalysisService:
    def __init__(
        self,
        database: Database,
        temp_dir: Path,
        tshark_path: Path | None = None,
        tool_factory: Callable[[], TShark] | None = None,
        zeek_factory: Callable[[], Zeek] | None = None,
    ) -> None:
        self._database = database
        self._temp_dir = temp_dir
        self._tool_factory = tool_factory or (lambda: TShark([str(find_tshark(tshark_path))]))
        self._zeek_factory = zeek_factory or (lambda: locate_zeek(DEFAULT_ZEEK_PATH))

    # -- queries -----------------------------------------------------------

    def list_runs(self, evidence_id: str) -> list[AnalysisRun]:
        with self._database.connection() as conn:
            return RunRepository(conn).list_for_evidence(evidence_id)

    def packet_page(
        self, run_id: str, filters: RecordFilter, offset: int, limit: int
    ) -> list[Packet]:
        with self._database.connection() as conn:
            return PacketRepository(conn).page(run_id, filters, offset, limit)

    def packet_count(self, run_id: str, filters: RecordFilter) -> int:
        with self._database.connection() as conn:
            return PacketRepository(conn).count(run_id, filters)

    def frame_events(self, run_id: str, frame_number: int) -> list[Event]:
        with self._database.connection() as conn:
            return EventRepository(conn).for_frame(run_id, frame_number)

    def connection_page(
        self, run_id: str, filters: RecordFilter, offset: int, limit: int
    ) -> list[Connection]:
        with self._database.connection() as conn:
            return ConnectionRepository(conn).page(run_id, filters, offset, limit)

    def connection_count(self, run_id: str, filters: RecordFilter) -> int:
        with self._database.connection() as conn:
            return ConnectionRepository(conn).count(run_id, filters)

    def connection_events(self, connection_id: int) -> list[Event]:
        with self._database.connection() as conn:
            return EventRepository(conn).for_connection(connection_id)

    # -- analysis ----------------------------------------------------------

    def analyze_all(
        self,
        evidence_id: str,
        progress: ProgressCallback = no_progress,
        is_cancelled: CancelCheck = never_cancelled,
    ) -> list[AnalysisResult]:
        """TShark, then Zeek. A missing engine is reported and the other still runs."""
        results: list[AnalysisResult] = []
        engines = (("tshark", self.analyze), ("zeek", self.analyze_zeek))
        for index, (name, analyze) in enumerate(engines):

            def share(done: int, total: int, index: int = index) -> None:
                part = done / total if total else 1.0
                progress(int((index + part) * _PERMILLE / len(engines)), _PERMILLE)

            try:
                results.append(analyze(evidence_id, share, is_cancelled))
            except ToolError as exc:
                results.append(
                    AnalysisResult("", RunStatus.FAILED, 0, 0, f"not run: {exc}", engine=name)
                )
            if results[-1].status is RunStatus.CANCELLED:
                break
        return results

    def analyze_and_correlate(
        self,
        evidence_id: str,
        progress: ProgressCallback = no_progress,
        is_cancelled: CancelCheck = never_cancelled,
    ) -> tuple[list[AnalysisResult], CorrelationSummary | None]:
        """Both engines, then links between their latest complete runs.

        Cancelling during correlation keeps the analyses and records no links.
        """

        # The bar keeps its last 15% for correlation, which follows both analyses.
        def analysis_share(done: int, total: int) -> None:
            progress(done * 85, total * 100)

        results = self.analyze_all(evidence_id, analysis_share, is_cancelled)
        summary = None
        if any(result.status is RunStatus.COMPLETED for result in results):
            try:
                summary = CorrelationService(self._database).correlate(evidence_id, is_cancelled)
            except OperationCancelled:
                summary = None
        progress(_PERMILLE, _PERMILLE)
        return results, summary

    def analyze(
        self,
        evidence_id: str,
        progress: ProgressCallback = no_progress,
        is_cancelled: CancelCheck = never_cancelled,
    ) -> AnalysisResult:
        """Packet and protocol metadata with TShark."""
        item = self._analyzable(evidence_id)
        # A missing or unusable tool is reported without creating a run.
        tool = self._tool_factory()
        version = tool.version()
        run = self._start_run(
            item,
            {"engine": "tshark", "arguments": tool.arguments("<evidence>")},
            {
                "tshark": str(version),
                "tshark_path": tool.executable,
                "tshark_version_tested": version.tested,
            },
        )

        def extract(run, item, counts, progress, is_cancelled) -> None:
            self._extract_packets(tool, run, item, counts, progress, is_cancelled)

        return self._complete(run, item, extract, progress, is_cancelled)

    def analyze_zeek(
        self,
        evidence_id: str,
        progress: ProgressCallback = no_progress,
        is_cancelled: CancelCheck = never_cancelled,
    ) -> AnalysisResult:
        """Connections and protocol records with Zeek."""
        item = self._analyzable(evidence_id)
        zeek = self._zeek_factory()
        version = zeek.version()
        run = self._start_run(
            item,
            {"engine": "zeek", "arguments": [*ARGUMENTS, "-r", "<evidence>", *REDEFS]},
            {
                "zeek": str(version),
                "zeek_command": zeek.description,
                "wsl_distro": version.distro,
                "zeek_version_tested": version.tested,
            },
        )

        def extract(run, item, counts, progress, is_cancelled) -> None:
            self._extract_zeek(zeek, run, item, counts, progress, is_cancelled)

        return self._complete(run, item, extract, progress, is_cancelled)

    def _analyzable(self, evidence_id: str) -> Evidence:
        with self._database.connection() as conn:
            item = EvidenceRepository(conn).get(evidence_id)
            if item is None:
                raise NotFoundError("The evidence item no longer exists.")
            require_open_case(conn, item.case_id)
        return item

    def _complete(
        self,
        run: AnalysisRun,
        item: Evidence,
        extract: _Extract,
        progress: ProgressCallback,
        is_cancelled: CancelCheck,
    ) -> AnalysisResult:
        counts = _Counts()
        hashes: dict[str, str] = {}
        try:
            self._execute(run, item, extract, counts, hashes, progress, is_cancelled)
        except OperationCancelled:
            return self._finish(run, item, RunStatus.CANCELLED, counts, hashes, "Cancelled.")
        except NetForensicsError as exc:
            return self._finish(run, item, RunStatus.FAILED, counts, hashes, str(exc))
        except Exception as exc:
            self._finish(run, item, RunStatus.FAILED, counts, hashes, f"Unexpected error: {exc}")
            raise
        progress(_PERMILLE, _PERMILLE)
        return self._finish(run, item, RunStatus.COMPLETED, counts, hashes, None)

    def _start_run(
        self, item: Evidence, config: dict[str, object], versions: dict[str, object]
    ) -> AnalysisRun:
        run = AnalysisRun(
            run_id=str(uuid.uuid4()),
            case_id=item.case_id,
            evidence_id=item.evidence_id,
            status=RunStatus.RUNNING,
            started_at_utc=utc_now(),
            config_json=json.dumps(config),
            tool_versions_json=json.dumps(versions),
        )
        with self._database.connection() as conn, self._database.transaction(conn):
            RunRepository(conn).insert(run)
            AuditRepository(conn).append(
                "analysis.started",
                "analysis_run",
                run.run_id,
                {
                    "case_id": run.case_id,
                    "evidence_id": run.evidence_id,
                    "engine": run.engine,
                    "versions": versions,
                },
            )
        return run

    def _execute(
        self,
        run: AnalysisRun,
        item: Evidence,
        extract: _Extract,
        counts: _Counts,
        hashes: dict[str, str],
        progress: ProgressCallback,
        is_cancelled: CancelCheck,
    ) -> None:
        """Progress: hash before 0-10 %, extraction 10-90 %, hash after 90-100 %."""
        path = Path(item.original_path)

        def span(low: int, high: int) -> ProgressCallback:
            def report(done: int, total: int) -> None:
                share = min(1.0, done / total) if total else 1.0
                progress(int(low + (high - low) * share), _PERMILLE)

            return report

        hashes["before"] = self._checked_hash(item, path, span(0, 100), is_cancelled)
        failure: NetForensicsError | None = None
        try:
            extract(run, item, counts, span(100, 900), is_cancelled)
        except OperationCancelled:
            raise
        except NetForensicsError as exc:
            failure = exc

        # Verify the file even when extraction failed.
        hashes["after"] = self._checked_hash(item, path, span(900, 1000), is_cancelled)
        if failure is not None:
            raise failure

    def _extract_packets(
        self,
        tool: TShark,
        run: AnalysisRun,
        item: Evidence,
        counts: _Counts,
        progress: ProgressCallback,
        is_cancelled: CancelCheck,
    ) -> None:
        with tool.dissect(Path(item.original_path), self._temp_dir, is_cancelled) as lines:
            packets: list[Packet] = []
            events: list[Event] = []
            try:
                for line in lines:
                    parsed = parse_line(line)
                    if parsed is None:
                        continue
                    packet, found = parsed
                    packets.append(packet)
                    events.extend(found)
                    # Estimate: each frame also has a small record header.
                    counts.bytes += (packet.frame_length or 0) + 16
                    if len(packets) >= _BATCH:
                        self._store(run, packets, events, counts)
                        progress(counts.bytes, item.file_size_bytes)
            finally:
                # Keep what was read before an error; cancellation deletes it.
                self._store(run, packets, events, counts)

    def _extract_zeek(
        self,
        zeek: Zeek,
        run: AnalysisRun,
        item: Evidence,
        counts: _Counts,
        progress: ProgressCallback,
        is_cancelled: CancelCheck,
    ) -> None:
        """Zeek reports no progress, so it only advances while logs are stored."""
        with zeek.analyze(Path(item.original_path), self._temp_dir, is_cancelled) as output:
            progress(1, 2)
            ids: dict[str, int] = {}
            try:
                connections: list[Connection] = []
                for record in read_log(output.log_dir, "conn"):
                    connections.append(parse_connection(record))
                    if len(connections) >= _BATCH:
                        self._store_connections(run, connections, ids, counts, is_cancelled)
                self._store_connections(run, connections, ids, counts, is_cancelled)

                events: list[Event] = []
                for event in parse_events(output.log_dir, lambda uid: ids.get(uid or "")):
                    events.append(event)
                    if len(events) >= _BATCH:
                        self._store_zeek_events(run, events, counts, is_cancelled)
                self._store_zeek_events(run, events, counts, is_cancelled)
            except ToolError:
                # A failed Zeek can leave a half-written log; report Zeek's own error.
                if output.error is None:
                    raise
            if output.error is not None:
                raise ToolError(output.error)

    def _store_connections(
        self,
        run: AnalysisRun,
        connections: list[Connection],
        ids: dict[str, int],
        counts: _Counts,
        is_cancelled: CancelCheck,
    ) -> None:
        if is_cancelled():
            raise OperationCancelled("Analysis cancelled.")
        if not connections:
            return
        with self._database.connection() as conn, self._database.transaction(conn):
            repository = ConnectionRepository(conn)
            ids.update(repository.insert_many(run.run_id, run.evidence_id, connections))
        counts.connections += len(connections)
        connections.clear()

    def _store_zeek_events(
        self,
        run: AnalysisRun,
        events: list[Event],
        counts: _Counts,
        is_cancelled: CancelCheck,
    ) -> None:
        if is_cancelled():
            raise OperationCancelled("Analysis cancelled.")
        if not events:
            return
        with self._database.connection() as conn, self._database.transaction(conn):
            EventRepository(conn).insert_many(
                run.run_id, run.evidence_id, events, "zeek", counts.events
            )
        counts.events += len(events)
        events.clear()

    def _store(
        self, run: AnalysisRun, packets: list[Packet], events: list[Event], counts: _Counts
    ) -> None:
        if not packets:
            return
        with self._database.connection() as conn, self._database.transaction(conn):
            PacketRepository(conn).insert_many(run.run_id, run.evidence_id, packets)
            EventRepository(conn).insert_many(run.run_id, run.evidence_id, events)
        counts.packets += len(packets)
        counts.events += len(events)
        packets.clear()
        events.clear()

    def _checked_hash(
        self,
        item: Evidence,
        path: Path,
        progress: ProgressCallback,
        is_cancelled: CancelCheck,
    ) -> str:
        """Hash the file and record a verification problem on the evidence."""
        try:
            digest = digest_file(path, progress=progress, is_cancelled=is_cancelled)
        except FileNotFoundError as exc:
            self._record_integrity(item, VerificationStatus.MISSING)
            raise _IntegrityProblem("The evidence file is not at its recorded path.") from exc
        except (OSError, FileChangedError) as exc:
            self._record_integrity(item, VerificationStatus.ERROR)
            raise _IntegrityProblem(f"The evidence file cannot be read reliably: {exc}") from exc
        if digest.sha256 != item.sha256_at_import:
            self._record_integrity(item, VerificationStatus.MISMATCH)
            raise _IntegrityProblem(
                "INTEGRITY PROBLEM: the file's SHA-256 differs from the value at import."
            )
        return digest.sha256

    def _record_integrity(self, item: Evidence, status: VerificationStatus) -> None:
        with self._database.connection() as conn, self._database.transaction(conn):
            EvidenceRepository(conn).record_verification(item.evidence_id, status, utc_now())
            AuditRepository(conn).append(
                "evidence.verified",
                "evidence",
                item.evidence_id,
                {"case_id": item.case_id, "status": status, "during": "analysis"},
            )

    def _finish(
        self,
        run: AnalysisRun,
        item: Evidence,
        status: RunStatus,
        counts: _Counts,
        hashes: dict[str, str],
        message: str | None,
    ) -> AnalysisResult:
        finished = replace(
            run,
            status=status,
            finished_at_utc=utc_now(),
            sha256_before=hashes.get("before"),
            sha256_after=hashes.get("after"),
            error_message=message,
        )
        with self._database.connection() as conn, self._database.transaction(conn):
            if status is RunStatus.CANCELLED:
                EventRepository(conn).delete_run(run.run_id, item.evidence_id)
                PacketRepository(conn).delete_run(run.run_id)
                ConnectionRepository(conn).delete_run(run.run_id)
                counts.packets = counts.events = counts.connections = 0
            RunRepository(conn).finish(finished)
            if "after" in hashes:
                # "after" is only set when the file still matched the import hash.
                EvidenceRepository(conn).record_verification(
                    item.evidence_id, VerificationStatus.MATCH, finished.finished_at_utc
                )
            AuditRepository(conn).append(
                f"analysis.{status}",
                "analysis_run",
                run.run_id,
                {
                    "case_id": run.case_id,
                    "evidence_id": run.evidence_id,
                    "engine": run.engine,
                    "packets": counts.packets,
                    "connections": counts.connections,
                    "events": counts.events,
                    "sha256_before": finished.sha256_before,
                    "sha256_after": finished.sha256_after,
                    "message": message,
                },
            )
        logger.info(
            "Analysis finished",
            extra={"run_id": run.run_id, "status": status, "packets": counts.packets},
        )
        return AnalysisResult(
            run.run_id,
            status,
            counts.packets,
            counts.events,
            message,
            engine=run.engine,
            connections=counts.connections,
        )
