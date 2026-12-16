"""Read access to the audit log and verification of its hash chain."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterator

from netforensics.core.audit_chain import GENESIS_HASH, ChainVerification, verify_chain
from netforensics.core.errors import OperationCancelled
from netforensics.core.models import AuditEntry
from netforensics.storage.database import Database
from netforensics.storage.repositories.audit_repository import AuditRepository


class AuditService:
    def __init__(self, database: Database) -> None:
        self._database = database

    def recent(self, limit: int = 1000) -> list[AuditEntry]:
        with self._database.connection() as conn:
            return AuditRepository(conn).recent(limit)

    def verify(self, is_cancelled: Callable[[], bool] = lambda: False) -> ChainVerification:
        def entries(repository: AuditRepository) -> Iterator[AuditEntry]:
            for entry in repository.iter_all():
                if is_cancelled():
                    raise OperationCancelled("Audit verification cancelled.")
                yield entry

        with self._database.connection() as conn:
            try:
                return verify_chain(entries(AuditRepository(conn)))
            except sqlite3.DatabaseError as exc:
                return ChainVerification(
                    False, 0, GENESIS_HASH, reason=f"audit log cannot be read: {exc}"
                )
