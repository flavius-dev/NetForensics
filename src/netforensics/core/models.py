"""Domain records shared by the engine, storage and UI."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum


def utc_now() -> str:
    """Current time in the record-timestamp format (ISO-8601 UTC, microseconds)."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class CaseStatus(StrEnum):
    OPEN = "open"
    CLOSED = "closed"
    ARCHIVED = "archived"


class CaptureFormat(StrEnum):
    PCAP = "pcap"
    PCAPNG = "pcapng"


class VerificationStatus(StrEnum):
    UNVERIFIED = "unverified"
    MATCH = "match"
    MISMATCH = "mismatch"
    MISSING = "missing"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class Case:
    case_id: str
    name: str
    description: str | None
    analyst: str | None
    status: CaseStatus
    created_at_utc: str
    updated_at_utc: str


@dataclass(frozen=True, slots=True)
class Evidence:
    evidence_id: str
    case_id: str
    original_path: str
    file_name: str
    file_size_bytes: int
    file_format: CaptureFormat
    sha256_at_import: str
    imported_at_utc: str
    last_verified_at_utc: str | None = None
    last_verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    notes: str | None = None


@dataclass(frozen=True, slots=True)
class AuditEntry:
    entry_id: int
    ts_utc: str
    action: str
    entity_type: str | None
    entity_id: str | None
    details_json: str
    prev_hash: str
    entry_hash: str
