"""Streaming SHA-256 of evidence files, opened read-only."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from netforensics.core.errors import FileChangedError, OperationCancelled
from netforensics.core.models import CaptureFormat

CHUNK_SIZE = 1024 * 1024

ProgressCallback = Callable[[int, int], None]
"""``(bytes_done, bytes_total)``"""
CancelCheck = Callable[[], bool]


def no_progress(done: int, total: int) -> None:
    pass


def never_cancelled() -> bool:
    return False


@dataclass(frozen=True, slots=True)
class FileDigest:
    sha256: str
    size_bytes: int
    modified_ns: int
    capture_format: CaptureFormat | None


def digest_file(
    path: Path,
    inspect: Callable[[BinaryIO], CaptureFormat] | None = None,
    progress: ProgressCallback = no_progress,
    is_cancelled: CancelCheck = never_cancelled,
) -> FileDigest:
    """Hash ``path``, optionally validating its format through the same handle.

    Raises ``FileChangedError`` if size or modification time change while
    reading, because the digest would not describe any single file state.
    """
    with path.open("rb") as stream:
        before = os.fstat(stream.fileno())
        capture_format = None
        if inspect is not None:
            capture_format = inspect(stream)
            stream.seek(0)

        digest = hashlib.sha256()
        done = 0
        while True:
            if is_cancelled():
                raise OperationCancelled("Hashing cancelled.")
            chunk = stream.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            done += len(chunk)
            progress(done, before.st_size)
        after = os.fstat(stream.fileno())

    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns) or (
        done != after.st_size
    ):
        raise FileChangedError("The file changed while it was being read.")
    return FileDigest(digest.hexdigest(), done, after.st_mtime_ns, capture_format)
