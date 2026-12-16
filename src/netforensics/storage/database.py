"""SQLite access layer: connections, transactions and schema migrations.

Design notes
------------
* Connections are opened in autocommit mode (``isolation_level=None``) and
  transactions are explicit via :meth:`Database.transaction`. This avoids the
  implicit, surprising transaction handling of the ``sqlite3`` module.
* Every connection enables ``foreign_keys`` (off by default in SQLite).
* WAL journal mode lets the GUI read while a background worker writes.
* Migrations are numbered SQL files (``NNNN_name.sql``) shipped inside the
  package. The applied version is stored in ``PRAGMA user_version``. Each
  migration runs in its own transaction together with the version bump, so a
  failed migration leaves the database at the previous version.
* SQLite connections are not shared between threads. Background workers
  must open their own connection with :meth:`Database.connect`.
"""

from __future__ import annotations

import logging
import re
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

logger = logging.getLogger(__name__)

_MIGRATIONS_PACKAGE = "netforensics.storage.migrations"
_MIGRATION_NAME = re.compile(r"^(\d{4})_[a-z0-9_]+\.sql$")
_BUSY_TIMEOUT_S = 10.0


class DatabaseError(Exception):
    """Raised for schema/migration problems that the application cannot fix itself."""


@dataclass(frozen=True, slots=True)
class Migration:
    version: int
    name: str
    sql: str


def discover_migrations() -> list[Migration]:
    """Return the packaged migrations ordered by version, validating numbering."""
    migrations: list[Migration] = []
    for entry in resources.files(_MIGRATIONS_PACKAGE).iterdir():
        match = _MIGRATION_NAME.match(entry.name)
        if not match:
            continue
        migrations.append(
            Migration(
                version=int(match.group(1)),
                name=entry.name,
                sql=entry.read_text(encoding="utf-8"),
            )
        )
    migrations.sort(key=lambda m: m.version)
    expected = list(range(1, len(migrations) + 1))
    actual = [m.version for m in migrations]
    if actual != expected:
        raise DatabaseError(f"Migration numbering must be contiguous from 1, found {actual}")
    return migrations


class Database:
    """Owns the database file location and its schema lifecycle."""

    def __init__(self, path: Path) -> None:
        self._path = path

    @property
    def path(self) -> Path:
        return self._path

    def connect(self) -> sqlite3.Connection:
        """Open a new configured connection. Caller is responsible for closing it."""
        conn = sqlite3.connect(
            self._path,
            timeout=_BUSY_TIMEOUT_S,
            isolation_level=None,
            detect_types=0,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        return conn

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
        finally:
            conn.close()

    @staticmethod
    @contextmanager
    def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
        """``BEGIN IMMEDIATE`` ... ``COMMIT``, rolling back on any exception."""
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        else:
            conn.execute("COMMIT")

    @staticmethod
    def schema_version(conn: sqlite3.Connection) -> int:
        return int(conn.execute("PRAGMA user_version").fetchone()[0])

    def migrate(self) -> int:
        """Apply pending migrations. Returns the resulting schema version."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        migrations = discover_migrations()
        latest = migrations[-1].version if migrations else 0

        with self.connection() as conn:
            current = self.schema_version(conn)
            if current > latest:
                raise DatabaseError(
                    f"Database schema version {current} is newer than this application "
                    f"supports ({latest}). Refusing to open it to avoid data corruption."
                )
            for migration in migrations:
                if migration.version <= current:
                    continue
                logger.info("Applying database migration %s", migration.name)
                self._apply(conn, migration)
            return self.schema_version(conn)

    @staticmethod
    def _apply(conn: sqlite3.Connection, migration: Migration) -> None:
        # executescript() commits any pending transaction first and then runs
        # the script as-is, so BEGIN/COMMIT are part of the script itself.
        # user_version lives in the database header and is transactional.
        script = (
            "BEGIN IMMEDIATE;\n"
            f"{migration.sql}\n"
            f"PRAGMA user_version = {migration.version:d};\n"
            "COMMIT;\n"
        )
        try:
            conn.executescript(script)
        except sqlite3.Error as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise DatabaseError(f"Migration {migration.name} failed: {exc}") from exc
