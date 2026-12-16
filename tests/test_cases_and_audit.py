from __future__ import annotations

import json
import threading

import pytest

from netforensics.core.audit import AuditService
from netforensics.core.audit_chain import GENESIS_HASH, compute_entry_hash
from netforensics.core.cases import CaseService
from netforensics.core.errors import NotFoundError, OperationCancelled, ValidationError
from netforensics.core.models import CaseStatus
from netforensics.storage.database import Database
from netforensics.storage.repositories.audit_repository import AuditRepository


def _tamper(database: Database, *statements: str) -> None:
    """Simulate someone with file access: drop the guards, then edit."""
    with database.connection() as conn:
        conn.execute("DROP TRIGGER trg_audit_log_no_update")
        conn.execute("DROP TRIGGER trg_audit_log_no_delete")
        for statement in statements:
            conn.execute(statement)


def _three_entries(database: Database) -> AuditService:
    cases = CaseService(database)
    for name in ("alpha", "beta", "gamma"):
        cases.create(name)
    return AuditService(database)


def test_case_lifecycle_is_audited(database: Database) -> None:
    service = CaseService(database)
    case = service.create("  Incident 7 ", analyst="  ")
    assert (case.name, case.analyst, case.status) == ("Incident 7", None, CaseStatus.OPEN)

    service.update(case.case_id, "Incident 7", description="lab")
    service.set_status(case.case_id, CaseStatus.CLOSED)
    assert service.get(case.case_id).status is CaseStatus.CLOSED
    assert [c.case_id for c in service.list_all()] == [case.case_id]

    entries = AuditService(database).recent()
    assert [e.action for e in entries] == ["case.status_changed", "case.updated", "case.created"]
    assert json.loads(entries[1].details_json) == {"description": {"old": None, "new": "lab"}}


def test_unchanged_update_adds_no_entry(database: Database) -> None:
    service = CaseService(database)
    case = service.create("a")
    service.update(case.case_id, "a")
    service.set_status(case.case_id, CaseStatus.OPEN)
    assert len(AuditService(database).recent()) == 1


def test_case_validation(database: Database) -> None:
    service = CaseService(database)
    with pytest.raises(ValidationError):
        service.create("   ")
    with pytest.raises(NotFoundError):
        service.get("nope")

    case = service.create("a")
    service.set_status(case.case_id, CaseStatus.ARCHIVED)
    with pytest.raises(ValidationError):
        service.update(case.case_id, "b")
    assert service.set_status(case.case_id, CaseStatus.OPEN).status is CaseStatus.OPEN


def test_audit_requires_transaction(database: Database) -> None:
    with database.connection() as conn, pytest.raises(RuntimeError):
        AuditRepository(conn).append("x", "case", "1", {})


def test_empty_chain_is_valid(database: Database) -> None:
    result = AuditService(database).verify()
    assert result.ok and result.entries_checked == 0 and result.head_hash == GENESIS_HASH


def test_valid_chain(database: Database) -> None:
    audit = _three_entries(database)
    result = audit.verify()
    assert result.ok and result.entries_checked == 3
    assert result.head_hash == audit.recent(1)[0].entry_hash


@pytest.mark.parametrize(
    ("statement", "broken_id"),
    [
        ("UPDATE audit_log SET details_json = '{}' WHERE entry_id = 2", 2),
        ("UPDATE audit_log SET action = 'x' WHERE entry_id = 1", 1),
        ("UPDATE audit_log SET ts_utc = '2000-01-01' WHERE entry_id = 3", 3),
        ("UPDATE audit_log SET entity_id = X'00' WHERE entry_id = 2", 2),
        ("DELETE FROM audit_log WHERE entry_id = 2", 3),
        ("DELETE FROM audit_log WHERE entry_id = 1", 2),
    ],
)
def test_tampering_is_detected(database: Database, statement: str, broken_id: int) -> None:
    audit = _three_entries(database)
    _tamper(database, statement)
    result = audit.verify()
    assert not result.ok
    assert result.broken_entry_id == broken_id


def test_rewritten_entry_breaks_the_next_link(database: Database) -> None:
    audit = _three_entries(database)
    second = audit.recent()[1]
    forged = compute_entry_hash(
        2, second.ts_utc, "forged", "case", second.entity_id, "{}", second.prev_hash
    )
    _tamper(
        database,
        "UPDATE audit_log SET action = 'forged', details_json = '{}', "
        f"entry_hash = '{forged}' WHERE entry_id = 2",
    )
    assert audit.verify().broken_entry_id == 3


def test_removing_the_newest_entry_is_not_detectable(database: Database) -> None:
    """Documented limitation: only the recorded head hash reveals truncation."""
    audit = _three_entries(database)
    head = audit.verify().head_hash
    _tamper(database, "DELETE FROM audit_log WHERE entry_id = 3")
    result = audit.verify()
    assert result.ok
    assert result.head_hash != head


def test_verification_can_be_cancelled(database: Database) -> None:
    audit = _three_entries(database)
    with pytest.raises(OperationCancelled):
        audit.verify(is_cancelled=lambda: True)


def test_concurrent_writers_keep_one_chain(database: Database) -> None:
    errors: list[BaseException] = []

    def create_many() -> None:
        try:
            for i in range(15):
                CaseService(database).create(f"case {i}")
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=create_many) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert not errors
    result = AuditService(database).verify()
    assert result.ok and result.entries_checked == 60
