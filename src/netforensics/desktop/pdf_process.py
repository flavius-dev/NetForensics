"""Lay out the PDF in a separate process.

Qt's layout of a long document holds the interpreter lock for seconds, which
froze the window and could not be cancelled. A child process has neither
problem: cancelling stops it.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path

from netforensics.core.errors import NetForensicsError, OperationCancelled
from netforensics.core.evidence.hashing import CancelCheck, ProgressCallback

RENDER_OPTION = "--render-pdf"
TIMEOUT_S = 30 * 60
_STDERR_LIMIT = 2000


def _command() -> list[str]:
    # A packaged executable is its own interpreter and takes no "-m".
    if getattr(sys, "frozen", False):
        return [sys.executable, RENDER_OPTION]
    return [sys.executable, "-m", "netforensics", RENDER_OPTION]


def run_renderer(arguments: Sequence[str]) -> int:
    """The child: ``page.html target.pdf footer``. Prints ``done total`` per page."""
    from PySide6.QtGui import QGuiApplication

    from netforensics.core.evidence.hashing import never_cancelled
    from netforensics.desktop.pdf_report import render_pdf

    page, target, footer = arguments
    app = QGuiApplication.instance() or QGuiApplication([])

    def report(done: int, total: int) -> None:
        # A windowed executable has no console streams; progress is then not shown.
        if sys.stdout is not None:
            print(done, total, flush=True)

    try:
        render_pdf(
            Path(page).read_text(encoding="utf-8"), Path(target), footer, report, never_cancelled
        )
    except (NetForensicsError, OSError) as exc:
        if sys.stderr is not None:
            print(exc, file=sys.stderr)
        return 1
    del app
    return 0


class PdfProcessRenderer:
    """A ``PdfRenderer`` for the report service."""

    def __init__(
        self, temp_dir: Path, command: Sequence[str] | None = None, timeout_s: float = TIMEOUT_S
    ) -> None:
        self._temp_dir = temp_dir
        self._command = list(command) if command else _command()
        self._timeout_s = timeout_s

    def __call__(
        self,
        page_html: str,
        path: Path,
        footer: str,
        progress: ProgressCallback,
        is_cancelled: CancelCheck,
    ) -> None:
        self._temp_dir.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix="report-", dir=self._temp_dir))
        try:
            page = work / "page.html"
            page.write_text(page_html, encoding="utf-8")
            self._run(work, [*self._command, str(page), str(path), footer], progress, is_cancelled)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def _run(
        self,
        work: Path,
        argv: list[str],
        progress: ProgressCallback,
        is_cancelled: CancelCheck,
    ) -> None:
        output, errors = work / "stdout.txt", work / "stderr.txt"
        with output.open("wb") as out, errors.open("wb") as err, output.open("rb") as tail:
            try:
                process = subprocess.Popen(  # noqa: S603 - argument list, no shell
                    argv,
                    stdin=subprocess.DEVNULL,
                    stdout=out,
                    stderr=err,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except OSError as exc:
                raise NetForensicsError(f"The PDF renderer cannot be started: {exc}") from exc
            deadline = time.monotonic() + self._timeout_s
            pending = b""
            try:
                while True:
                    if is_cancelled():
                        raise OperationCancelled("Report cancelled.")
                    finished = process.poll() is not None
                    *lines, pending = (pending + tail.read()).split(b"\n")
                    for line in lines:
                        done, _, total = line.strip().partition(b" ")
                        if done.isdigit() and total.isdigit():
                            progress(int(done), int(total))
                    if finished:
                        break
                    if time.monotonic() > deadline:
                        raise NetForensicsError(
                            f"The PDF was not ready after {self._timeout_s:.0f} s."
                        )
                    time.sleep(0.05)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
        if process.returncode != 0:
            message = errors.read_bytes()[-_STDERR_LIMIT:].decode("utf-8", "replace").strip()
            raise NetForensicsError(f"The PDF renderer failed: {message}")
