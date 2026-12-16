"""The unified timeline of one evidence item and the provenance of its rows."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, replace
from datetime import UTC, datetime

from netforensics.core.correlation import latest_completed
from netforensics.core.errors import ValidationError
from netforensics.storage.database import Database
from netforensics.storage.repositories.correlation_repository import CorrelationRepository
from netforensics.storage.repositories.event_repository import EventRepository
from netforensics.storage.repositories.finding_repository import FindingRepository
from netforensics.storage.repositories.run_repository import RunRepository
from netforensics.storage.repositories.timeline_repository import (
    CONNECTION,
    CONNECTION_FAILURE,
    FINDING,
    TimelineEntry,
    TimelineFilter,
    TimelineRepository,
)

ENTRY_TYPES = (
    FINDING,
    CONNECTION,
    CONNECTION_FAILURE,
    "dns_query",
    "dns_response",
    "dns_transaction",
    "http_request",
    "http_response",
    "http_transaction",
    "tls_client_hello",
    "tls_server_hello",
    "tls_session",
    "certificate",
    "file_transfer",
    "icmp",
    "zeek_notice",
)

_TIME = re.compile(r"(\d{4}-\d\d-\d\d(?:[ T]\d\d:\d\d(?::\d\d)?)?)(?:\.(\d{1,9}))?")


def parse_utc(text: str) -> int | None:
    """``YYYY-MM-DD[ HH:MM[:SS[.fraction]]]`` in UTC to nanoseconds; blank is None."""
    text = text.strip()
    if not text:
        return None
    error = ValidationError(f"Use UTC time as YYYY-MM-DD HH:MM:SS, not {text!r}.")
    match = _TIME.fullmatch(text)
    if not match:
        raise error
    try:
        moment = datetime.fromisoformat(match[1]).replace(tzinfo=UTC)
    except ValueError as exc:
        raise error from exc
    seconds = int((moment - datetime(1970, 1, 1, tzinfo=UTC)).total_seconds())
    return seconds * 1_000_000_000 + int((match[2] or "").ljust(9, "0"))


def _address(text: str | None) -> str | None:
    if text is None or not text.strip():
        return None
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError as exc:
        raise ValidationError(f"Not an IP address: {text.strip()!r}") from exc


def _finding_lines(repository: FindingRepository, finding_id: str) -> list[str]:
    finding = repository.get(finding_id)
    if finding is None:
        return []
    records = repository.supporting(finding_id, 8)
    return [
        f"{finding.rule_id}: {finding.explanation}",
        f"Limitations: {finding.limitations}",
        f"Supporting records ({len(records)} of {finding.evidence_total}):",
        *(f"{r.kind}: {r.summary} [frames: {r.frames_text}]" for r in records),
    ]


@dataclass(frozen=True, slots=True)
class TimelinePage:
    entries: list[TimelineEntry]
    total: int
    engines: tuple[str, ...]
    """Engines with a complete run; the others are absent from the timeline."""


class TimelineService:
    def __init__(self, database: Database) -> None:
        self._database = database

    def page(
        self, evidence_id: str, filters: TimelineFilter, offset: int, limit: int
    ) -> TimelinePage:
        filters = replace(filters, src_ip=_address(filters.src_ip), dst_ip=_address(filters.dst_ip))
        with self._database.connection() as conn:
            latest = latest_completed(RunRepository(conn).list_for_evidence(evidence_id))
            runs = {engine: run.run_id for engine, run in sorted(latest.items())}
            repository = TimelineRepository(conn)
            return TimelinePage(
                repository.page(runs, filters, offset, limit),
                repository.count(runs, filters),
                tuple(runs),
            )

    def provenance(self, key: str) -> list[str]:
        """Where a row comes from and what it is linked to, as display lines."""
        with self._database.connection() as conn:
            links = CorrelationRepository(conn)
            if key.startswith("f:"):
                return _finding_lines(FindingRepository(conn), key[2:])
            if key.startswith("c:"):
                connection_id = int(key[2:])
                lines = [
                    f"zeek record: {event.description}  {event.details_json}"
                    for event in EventRepository(conn).for_connection(connection_id, 8)
                ]
                lines += [
                    f"{s.link.method} -> frame {s.frame_number}: {s.description} "
                    f"({s.link.criteria}; candidates {s.link.candidates})"
                    for s in links.for_connection(connection_id, 10)
                ]
                return lines or ["No linked frames or records."]

            row = conn.execute(
                "SELECT source_engine, frame_number, details_json, ts_original, connection_id "
                "FROM events WHERE event_id = ?",
                (key,),
            ).fetchone()
            if row is None:
                return []
            where = f"frame {row['frame_number']}" if row["frame_number"] else "no frame reference"
            lines = [
                f"{row['source_engine']}  ·  {where}  ·  epoch {row['ts_original']}"
                f"  ·  {row['details_json']}"
            ]
            if row["connection_id"] is not None:
                lines.append(f"Zeek connection #{row['connection_id']} (by Zeek UID)")
            for stored in links.for_event(key, 10):
                link = stored.link
                if link.connection_id is not None:
                    target = f"connection #{link.connection_id}"
                elif link.tshark_event_id == key:
                    target = f"Zeek record: {stored.description}"
                else:
                    target = f"frame {stored.frame_number}: {stored.description}"
                lines.append(
                    f"{link.method} -> {target} ({link.criteria}; time difference "
                    f"{link.delta_ns / 1e6:+.3f} ms; candidates {link.candidates})"
                )
            return lines
