"""Run one engine function on the thread pool with progress and cancellation.

The function receives ``(progress, is_cancelled)`` and must open its own
database connection, which the engine services do.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QObject, QRunnable, Signal

from netforensics.core.errors import NetForensicsError, OperationCancelled
from netforensics.core.evidence.hashing import CancelCheck, ProgressCallback
from netforensics.logging_setup import LOGGER_NAME

logger = logging.getLogger(LOGGER_NAME)

TaskFunction = Callable[[ProgressCallback, CancelCheck], Any]


class TaskSignals(QObject):
    progress = Signal(int)  # permille; byte counts would overflow a Qt int
    succeeded = Signal(object)
    failed = Signal(str)
    cancelled = Signal()


class BackgroundTask(QRunnable):
    """Keep a reference to the task until one of its final signals arrives."""

    def __init__(self, function: TaskFunction) -> None:
        super().__init__()
        self.setAutoDelete(False)
        self.signals = TaskSignals()
        self._function = function
        self._cancel = threading.Event()
        self._permille = -1

    def cancel(self) -> None:
        self._cancel.set()

    def _progress(self, done: int, total: int) -> None:
        permille = 1000 if total <= 0 else min(1000, done * 1000 // total)
        if permille != self._permille:
            self._permille = permille
            self.signals.progress.emit(permille)

    def run(self) -> None:
        try:
            result = self._function(self._progress, self._cancel.is_set)
        except OperationCancelled:
            self.signals.cancelled.emit()
        except NetForensicsError as exc:
            self.signals.failed.emit(str(exc))
        except Exception as exc:  # The UI must always learn that the task ended.
            logger.exception("Background task failed")
            self.signals.failed.emit(f"Unexpected error: {exc}")
        else:
            self.signals.succeeded.emit(result)
