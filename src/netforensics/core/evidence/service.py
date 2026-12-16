"""Evidence import and integrity verification.

Evidence stays where it is: only its path, metadata and SHA-256 are recorded,
and the file is only ever opened for reading. Cancelled operations record
nothing. Each recorded change is written together with its audit entry.
"""

from __future__ import annotations

import logging
import stat
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from netforensics.core.cases import require_open_case
from netforensics.core.errors import (
    DuplicateEvidenceError,
    EvidenceError,
    FileChangedError,
    NotFoundError,
)
from netforensics.core.evidence.formats import detect_capture_format
from netforensics.core.evidence.hashing import (
    CancelCheck,
    ProgressCallback,
    digest_file,
    never_cancelled,
    no_progress,
)
from netforensics.core.models import Evidence, VerificationStatus, utc_now
from netforensics.logging_setup import LOGGER_NAME
from netforensics.storage.database import Database
from netforensics.storage.repositories.audit_repository import AuditRepository
from netforensics.storage.repositories.evidence_repository import EvidenceRepository

logger = logging.getLogger(LOGGER_NAME)


@dataclass(frozen=True, slots=True)
class VerificationResult:
    evidence_id: str
    status: VerificationStatus
    expected_sha256: str
    actual_sha256: str | None = None
    message: str | None = None


def _resolve_evidence_path(path: Path) -> Path:
    try:
        resolved = path.resolve(strict=True)
        mode = resolved.stat().st_mode
    except OSError as exc:
        raise EvidenceError(f"Cannot access the file: {exc.strerror or exc}") from exc
    if not stat.S_ISREG(mode):
        raise EvidenceError("Evidence must be a regular file.")
    try:
        str(resolved).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise EvidenceError("The file path contains characters that cannot be stored.") from exc
    return resolved


class EvidenceService:
    def __init__(self, database: Database) -> None:
        self._database = database

    def import_evidence(
        self,
        case_id: str,
        path: Path,
        notes: str | None = None,
        progress: ProgressCallback = no_progress,
        is_cancelled: CancelCheck = never_cancelled,
    ) -> Evidence:
        # Fail before hashing a large file if the case cannot accept it.
        with self._database.connection() as conn:
            require_open_case(conn, case_id)

        resolved = _resolve_evidence_path(path)
        try:
            digest = digest_file(resolved, detect_capture_format, progress, is_cancelled)
        except OSError as exc:
            raise EvidenceError(f"Cannot read the file: {exc.strerror or exc}") from exc
        assert digest.capture_format is not None

        item = Evidence(
            evidence_id=str(uuid.uuid4()),
            case_id=case_id,
            original_path=str(resolved),
            file_name=resolved.name,
            file_size_bytes=digest.size_bytes,
            file_format=digest.capture_format,
            sha256_at_import=digest.sha256,
            imported_at_utc=utc_now(),
            notes=(notes or "").strip() or None,
        )
        with self._database.connection() as conn, self._database.transaction(conn):
            require_open_case(conn, case_id)
            repository = EvidenceRepository(conn)
            existing = repository.find_by_hash(case_id, item.sha256_at_import)
            if existing is not None:
                raise DuplicateEvidenceError(
                    f"This content is already in the case as '{existing.file_name}'."
                )
            repository.insert(item)
            modified = datetime.fromtimestamp(digest.modified_ns / 1e9, UTC)
            AuditRepository(conn).append(
                "evidence.imported",
                "evidence",
                item.evidence_id,
                {
                    "case_id": case_id,
                    "original_path": item.original_path,
                    "file_size_bytes": item.file_size_bytes,
                    "file_format": item.file_format,
                    "sha256": item.sha256_at_import,
                    "file_modified_utc": modified.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                },
            )
        logger.info(
            "Evidence imported",
            extra={"case_id": case_id, "evidence_id": item.evidence_id},
        )
        return item

    def verify(
        self,
        evidence_id: str,
        progress: ProgressCallback = no_progress,
        is_cancelled: CancelCheck = never_cancelled,
    ) -> VerificationResult:
        """Re-hash the original file and record the outcome."""
        with self._database.connection() as conn:
            item = EvidenceRepository(conn).get(evidence_id)
        if item is None:
            raise NotFoundError("The evidence item no longer exists.")

        result = self._check_file(item, progress, is_cancelled)
        with self._database.connection() as conn, self._database.transaction(conn):
            EvidenceRepository(conn).record_verification(evidence_id, result.status, utc_now())
            AuditRepository(conn).append(
                "evidence.verified",
                "evidence",
                evidence_id,
                {
                    "case_id": item.case_id,
                    "status": result.status,
                    "expected_sha256": result.expected_sha256,
                    "actual_sha256": result.actual_sha256,
                    "message": result.message,
                },
            )
        level = logging.INFO if result.status is VerificationStatus.MATCH else logging.WARNING
        logger.log(
            level,
            "Evidence verified",
            extra={"evidence_id": evidence_id, "status": result.status},
        )
        return result

    @staticmethod
    def _check_file(
        item: Evidence, progress: ProgressCallback, is_cancelled: CancelCheck
    ) -> VerificationResult:
        def outcome(
            status: VerificationStatus, actual: str | None = None, message: str | None = None
        ) -> VerificationResult:
            return VerificationResult(
                item.evidence_id, status, item.sha256_at_import, actual, message
            )

        path = Path(item.original_path)
        try:
            if not stat.S_ISREG(path.stat().st_mode):
                return outcome(VerificationStatus.ERROR, message="The path is not a regular file.")
            digest = digest_file(path, progress=progress, is_cancelled=is_cancelled)
        except FileNotFoundError:
            return outcome(
                VerificationStatus.MISSING, message="The file is not at its recorded path."
            )
        except OSError as exc:
            return outcome(VerificationStatus.ERROR, message=str(exc.strerror or exc))
        except FileChangedError as exc:
            return outcome(VerificationStatus.ERROR, message=str(exc))

        if digest.sha256 != item.sha256_at_import:
            return outcome(
                VerificationStatus.MISMATCH,
                digest.sha256,
                "The content differs from the file that was imported.",
            )
        return outcome(VerificationStatus.MATCH, digest.sha256)

    def list_for_case(self, case_id: str) -> list[Evidence]:
        with self._database.connection() as conn:
            return EvidenceRepository(conn).list_for_case(case_id)
