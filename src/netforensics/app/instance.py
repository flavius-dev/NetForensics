"""One running application per data folder."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QLockFile

LOCK_FILE_NAME = "netforensics.lock"


def lock_data_dir(data_dir: Path) -> QLockFile | None:
    """The held lock, or ``None`` if another instance holds it. Keep the object."""
    data_dir.mkdir(parents=True, exist_ok=True)
    lock = QLockFile(str(data_dir / LOCK_FILE_NAME))
    # Stale only when the process that wrote it is gone, however long it runs.
    lock.setStaleLockTime(0)
    return lock if lock.tryLock(100) else None
