from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from capture_factory import pcap_bytes, pcapng_bytes
from netforensics.core.audit import AuditService
from netforensics.core.cases import CaseService
from netforensics.core.errors import (
    DuplicateEvidenceError,
    EvidenceError,
    FileChangedError,
    NotFoundError,
    OperationCancelled,
    UnsupportedFormatError,
    ValidationError,
)
from netforensics.core.evidence import hashing
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.models import CaptureFormat, CaseStatus, VerificationStatus
from netforensics.storage.database import Database


@pytest.fixture
def case_id(database: Database) -> str:
    return CaseService(database).create("case").case_id


@pytest.fixture
def service(database: Database) -> EvidenceService:
    return EvidenceService(database)


@pytest.fixture
def capture(tmp_path: Path) -> Path:
    path = tmp_path / "sample.pcap"
    path.write_bytes(pcap_bytes(packets=3))
    return path


def test_import_records_metadata_without_touching_the_file(
    database: Database, service: EvidenceService, case_id: str, capture: Path
) -> None:
    content, modified = capture.read_bytes(), capture.stat().st_mtime_ns

    item = service.import_evidence(case_id, capture, notes=" from lab ")

    assert item.sha256_at_import == hashlib.sha256(content).hexdigest()
    assert item.file_size_bytes == len(content)
    assert item.file_format is CaptureFormat.PCAP
    assert item.original_path == str(capture.resolve())
    assert item.notes == "from lab"
    assert item.last_verification_status is VerificationStatus.UNVERIFIED
    assert service.list_for_case(case_id) == [item]
    assert (capture.read_bytes(), capture.stat().st_mtime_ns) == (content, modified)

    entry = AuditService(database).recent(1)[0]
    assert entry.action == "evidence.imported"
    assert json.loads(entry.details_json)["sha256"] == item.sha256_at_import


def test_format_follows_content_not_extension(
    service: EvidenceService, case_id: str, tmp_path: Path
) -> None:
    path = tmp_path / "misnamed.pcap"
    path.write_bytes(pcapng_bytes())
    assert service.import_evidence(case_id, path).file_format is CaptureFormat.PCAPNG


def _nothing_recorded(database: Database, service: EvidenceService, case_id: str) -> bool:
    actions = [e.action for e in AuditService(database).recent()]
    return service.list_for_case(case_id) == [] and "evidence.imported" not in actions


def test_rejected_files(
    database: Database, service: EvidenceService, case_id: str, tmp_path: Path
) -> None:
    text = tmp_path / "notes.pcap"
    text.write_text("hello", encoding="utf-8")
    with pytest.raises(UnsupportedFormatError):
        service.import_evidence(case_id, text)
    with pytest.raises(EvidenceError):
        service.import_evidence(case_id, tmp_path / "absent.pcap")
    with pytest.raises(EvidenceError):
        service.import_evidence(case_id, tmp_path)
    assert _nothing_recorded(database, service, case_id)


def test_duplicate_content_in_a_case_is_rejected(
    database: Database, service: EvidenceService, case_id: str, capture: Path, tmp_path: Path
) -> None:
    service.import_evidence(case_id, capture)
    copy = tmp_path / "copy.pcap"
    copy.write_bytes(capture.read_bytes())
    with pytest.raises(DuplicateEvidenceError):
        service.import_evidence(case_id, copy)
    assert len(service.list_for_case(case_id)) == 1

    other = CaseService(database).create("other").case_id
    assert service.import_evidence(other, copy).case_id == other


def test_import_requires_an_open_case(
    database: Database, service: EvidenceService, case_id: str, capture: Path
) -> None:
    with pytest.raises(NotFoundError):
        service.import_evidence("nope", capture)
    CaseService(database).set_status(case_id, CaseStatus.CLOSED)
    with pytest.raises(ValidationError):
        service.import_evidence(case_id, capture)


def test_cancelled_import_records_nothing(
    database: Database, service: EvidenceService, case_id: str, capture: Path
) -> None:
    with pytest.raises(OperationCancelled):
        service.import_evidence(case_id, capture, is_cancelled=lambda: True)
    assert _nothing_recorded(database, service, case_id)


def test_failed_audit_write_rolls_back_the_import(
    database: Database,
    service: EvidenceService,
    case_id: str,
    capture: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(*args: object) -> None:
        raise RuntimeError("audit unavailable")

    monkeypatch.setattr(
        "netforensics.storage.repositories.audit_repository.AuditRepository.append", fail
    )
    with pytest.raises(RuntimeError):
        service.import_evidence(case_id, capture)
    assert service.list_for_case(case_id) == []


def test_progress_reaches_total(
    service: EvidenceService, case_id: str, capture: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hashing, "CHUNK_SIZE", 16)
    seen: list[tuple[int, int]] = []
    service.import_evidence(case_id, capture, progress=lambda d, t: seen.append((d, t)))
    size = capture.stat().st_size
    assert len(seen) > 1 and seen[-1] == (size, size)


def test_file_changing_during_hashing_is_refused(
    database: Database,
    service: EvidenceService,
    case_id: str,
    capture: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(hashing, "CHUNK_SIZE", 64)

    def append_once(done: int, total: int) -> None:
        if done == 64:
            with capture.open("ab") as stream:
                stream.write(b"extra")

    with pytest.raises(FileChangedError):
        service.import_evidence(case_id, capture, progress=append_once)
    assert _nothing_recorded(database, service, case_id)


def test_verification_outcomes(
    database: Database, service: EvidenceService, case_id: str, capture: Path
) -> None:
    item = service.import_evidence(case_id, capture)

    result = service.verify(item.evidence_id)
    assert result.status is VerificationStatus.MATCH
    assert result.actual_sha256 == item.sha256_at_import

    # Same size and timestamp, one byte different: only the hash can tell.
    times = capture.stat()
    data = bytearray(capture.read_bytes())
    data[-1] ^= 0xFF
    capture.write_bytes(bytes(data))
    os.utime(capture, ns=(times.st_atime_ns, times.st_mtime_ns))
    assert service.verify(item.evidence_id).status is VerificationStatus.MISMATCH

    capture.unlink()
    assert service.verify(item.evidence_id).status is VerificationStatus.MISSING

    capture.mkdir()
    assert service.verify(item.evidence_id).status is VerificationStatus.ERROR

    stored = service.list_for_case(case_id)[0]
    assert stored.last_verification_status is VerificationStatus.ERROR
    assert stored.last_verified_at_utc is not None
    assert stored.sha256_at_import == item.sha256_at_import
    actions = [e.action for e in AuditService(database).recent()]
    assert actions.count("evidence.verified") == 4
    assert AuditService(database).verify().ok


def test_cancelled_verification_keeps_previous_status(
    service: EvidenceService, case_id: str, capture: Path
) -> None:
    item = service.import_evidence(case_id, capture)
    with pytest.raises(OperationCancelled):
        service.verify(item.evidence_id, is_cancelled=lambda: True)
    stored = service.list_for_case(case_id)[0]
    assert stored.last_verification_status is VerificationStatus.UNVERIFIED


def test_verifying_unknown_evidence(service: EvidenceService) -> None:
    with pytest.raises(NotFoundError):
        service.verify("nope")
