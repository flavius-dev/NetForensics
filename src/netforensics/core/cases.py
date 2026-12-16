"""Case management. Cases are never deleted; they are closed or archived."""

from __future__ import annotations

import sqlite3
import uuid
from dataclasses import replace

from netforensics.core.errors import NotFoundError, ValidationError
from netforensics.core.models import Case, CaseStatus, utc_now
from netforensics.storage.database import Database
from netforensics.storage.repositories.audit_repository import AuditRepository
from netforensics.storage.repositories.case_repository import CaseRepository

_EDITABLE_FIELDS = ("name", "description", "analyst")


def require_case(conn: sqlite3.Connection, case_id: str) -> Case:
    case = CaseRepository(conn).get(case_id)
    if case is None:
        raise NotFoundError("The case no longer exists.")
    return case


def require_open_case(conn: sqlite3.Connection, case_id: str) -> Case:
    case = require_case(conn, case_id)
    if case.status is not CaseStatus.OPEN:
        raise ValidationError(f"Case '{case.name}' is {case.status}; reopen it first.")
    return case


def _clean_name(name: str) -> str:
    cleaned = name.strip()
    if not cleaned:
        raise ValidationError("A case needs a name.")
    return cleaned


def _clean_optional(text: str | None) -> str | None:
    cleaned = (text or "").strip()
    return cleaned or None


class CaseService:
    def __init__(self, database: Database) -> None:
        self._database = database

    def create(self, name: str, description: str | None = None, analyst: str | None = None) -> Case:
        now = utc_now()
        case = Case(
            case_id=str(uuid.uuid4()),
            name=_clean_name(name),
            description=_clean_optional(description),
            analyst=_clean_optional(analyst),
            status=CaseStatus.OPEN,
            created_at_utc=now,
            updated_at_utc=now,
        )
        with self._database.connection() as conn, self._database.transaction(conn):
            CaseRepository(conn).insert(case)
            AuditRepository(conn).append(
                "case.created",
                "case",
                case.case_id,
                {field: getattr(case, field) for field in _EDITABLE_FIELDS},
            )
        return case

    def update(
        self,
        case_id: str,
        name: str,
        description: str | None = None,
        analyst: str | None = None,
    ) -> Case:
        values = {
            "name": _clean_name(name),
            "description": _clean_optional(description),
            "analyst": _clean_optional(analyst),
        }
        with self._database.connection() as conn, self._database.transaction(conn):
            current = require_open_case(conn, case_id)
            changes = {
                field: {"old": getattr(current, field), "new": value}
                for field, value in values.items()
                if getattr(current, field) != value
            }
            if not changes:
                return current
            updated = replace(current, **values, updated_at_utc=utc_now())
            CaseRepository(conn).update(updated)
            AuditRepository(conn).append("case.updated", "case", case_id, changes)
        return updated

    def set_status(self, case_id: str, status: CaseStatus) -> Case:
        with self._database.connection() as conn, self._database.transaction(conn):
            current = require_case(conn, case_id)
            if current.status is status:
                return current
            updated = replace(current, status=status, updated_at_utc=utc_now())
            CaseRepository(conn).update(updated)
            AuditRepository(conn).append(
                "case.status_changed",
                "case",
                case_id,
                {"old": current.status, "new": status},
            )
        return updated

    def get(self, case_id: str) -> Case:
        with self._database.connection() as conn:
            return require_case(conn, case_id)

    def list_all(self) -> list[Case]:
        with self._database.connection() as conn:
            return CaseRepository(conn).list_all()
