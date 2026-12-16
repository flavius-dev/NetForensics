"""Audit log persistence. Entries can only be appended."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator, Mapping
from typing import Any

from netforensics.core.audit_chain import GENESIS_HASH, compute_entry_hash
from netforensics.core.models import AuditEntry, utc_now

_COLUMNS = "entry_id, ts_utc, action, entity_type, entity_id, details_json, prev_hash, entry_hash"


class AuditRepository:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def append(
        self,
        action: str,
        entity_type: str,
        entity_id: str,
        details: Mapping[str, Any],
    ) -> AuditEntry:
        """Add the next chain entry inside the caller's write transaction.

        The transaction makes the audited change and its entry atomic, and
        ``BEGIN IMMEDIATE`` stops two writers from chaining onto the same head.
        """
        if not self._conn.in_transaction:
            raise RuntimeError("audit entries must be written inside a transaction")

        last = self._conn.execute(
            "SELECT entry_id, entry_hash FROM audit_log ORDER BY entry_id DESC LIMIT 1"
        ).fetchone()
        entry_id = 1 if last is None else last["entry_id"] + 1
        prev_hash = GENESIS_HASH if last is None else last["entry_hash"]
        ts_utc = utc_now()
        details_json = json.dumps(dict(details), sort_keys=True, ensure_ascii=True)
        entry = AuditEntry(
            entry_id=entry_id,
            ts_utc=ts_utc,
            action=action,
            entity_type=entity_type,
            entity_id=entity_id,
            details_json=details_json,
            prev_hash=prev_hash,
            entry_hash=compute_entry_hash(
                entry_id, ts_utc, action, entity_type, entity_id, details_json, prev_hash
            ),
        )
        self._conn.execute(
            f"INSERT INTO audit_log ({_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",  # noqa: S608
            (
                entry.entry_id,
                entry.ts_utc,
                entry.action,
                entry.entity_type,
                entry.entity_id,
                entry.details_json,
                entry.prev_hash,
                entry.entry_hash,
            ),
        )
        return entry

    def iter_all(self) -> Iterator[AuditEntry]:
        """All entries, oldest first, streamed."""
        sql = f"SELECT {_COLUMNS} FROM audit_log ORDER BY entry_id"  # noqa: S608
        for row in self._conn.execute(sql):
            yield AuditEntry(**dict(row))

    def recent(self, limit: int) -> list[AuditEntry]:
        """The newest ``limit`` entries, newest first."""
        sql = f"SELECT {_COLUMNS} FROM audit_log ORDER BY entry_id DESC LIMIT ?"  # noqa: S608
        return [AuditEntry(**dict(row)) for row in self._conn.execute(sql, (limit,))]
