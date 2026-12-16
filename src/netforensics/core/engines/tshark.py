"""Locate and run TShark on a capture file (offline reading only).

TShark gets an argument list (never a shell), no name resolution, a throwaway
configuration profile so personal preferences and plugins cannot change the
results, and is stopped on cancellation or after a period without output.
"""

from __future__ import annotations

import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from netforensics.core.engines.tshark_parser import FIELDS
from netforensics.core.errors import OperationCancelled, ToolError
from netforensics.core.evidence.hashing import CancelCheck, never_cancelled

MINIMUM_MAJOR = 4
TESTED_MAJOR = 5
IDLE_TIMEOUT_S = 120.0
_VERSION_TIMEOUT_S = 30.0
_VERSION = re.compile(r"TShark \(Wireshark\) (\d+)\.(\d+)\.(\d+)")
_STDERR_LIMIT = 2000


@dataclass(frozen=True, slots=True)
class TSharkVersion:
    major: int
    minor: int
    patch: int

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"

    @property
    def tested(self) -> bool:
        return self.major == TESTED_MAJOR


def _executable_name() -> str:
    return "tshark.exe" if sys.platform == "win32" else "tshark"


def find_tshark(configured: Path | None = None) -> Path:
    """The configured executable, else the first one on PATH or in Program Files.

    A configured path that does not work is an error; there is no fallback.
    Only absolute PATH entries are searched, so a file planted in the current
    directory is never picked up.
    """
    if configured is not None:
        if not configured.is_file():
            raise ToolError(f"The configured TShark does not exist: {configured}")
        return configured
    directories = [Path(p) for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    if sys.platform == "win32":
        for variable in ("ProgramFiles", "ProgramFiles(x86)"):
            if base := os.environ.get(variable):
                directories.append(Path(base) / "Wireshark")
    for directory in directories:
        candidate = directory / _executable_name()
        if directory.is_absolute() and candidate.is_file():
            return candidate
    raise ToolError(
        "TShark was not found. Install Wireshark, or set tshark_path in settings.json "
        "(or NETFORENSICS_TSHARK_PATH)."
    )


def _creation_flags() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0)


class TShark:
    def __init__(self, command: Sequence[str], idle_timeout_s: float = IDLE_TIMEOUT_S) -> None:
        self._command = list(command)
        self._idle_timeout_s = idle_timeout_s

    @property
    def executable(self) -> str:
        return self._command[0]

    def version(self) -> TSharkVersion:
        try:
            done = subprocess.run(  # noqa: S603 - argument list, resolved executable
                [*self._command, "--version"],
                capture_output=True,
                timeout=_VERSION_TIMEOUT_S,
                creationflags=_creation_flags(),
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ToolError(f"TShark cannot be run: {exc}") from exc
        match = _VERSION.search(done.stdout.decode("utf-8", "replace"))
        if done.returncode != 0 or not match:
            raise ToolError(f"{self.executable} did not report a TShark version.")
        version = TSharkVersion(*(int(part) for part in match.groups()))
        if version.major < MINIMUM_MAJOR:
            raise ToolError(f"TShark {version} is too old; {MINIMUM_MAJOR}.0 or newer is needed.")
        return version

    @staticmethod
    def arguments(capture: Path | str) -> list[str]:
        arguments = ["-r", str(capture), "-n", "-T", "ek"]
        for field in FIELDS:
            arguments += ["-e", field]
        return arguments

    @contextmanager
    def dissect(
        self, capture: Path, temp_root: Path, is_cancelled: CancelCheck = never_cancelled
    ) -> Iterator[Iterator[str]]:
        """Yield the output lines; a non-zero exit raises ``ToolError`` after them."""
        temp_root.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix="tshark-", dir=temp_root))
        try:
            with (work / "stderr.txt").open("w+b") as errors:
                env = dict(os.environ, WIRESHARK_CONFIG_DIR=str(work / "profile"))
                try:
                    process = subprocess.Popen(  # noqa: S603 - argument list, no shell
                        [*self._command, *self.arguments(capture)],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=errors,
                        cwd=work,
                        env=env,
                        creationflags=_creation_flags(),
                    )
                except OSError as exc:
                    raise ToolError(f"TShark cannot be started: {exc}") from exc
                lines: queue.Queue[bytes | None] = queue.Queue(maxsize=1000)
                stop = threading.Event()
                reader = threading.Thread(
                    target=_pump, args=(process.stdout, lines, stop), daemon=True
                )
                reader.start()
                try:
                    yield self._lines(process, lines, errors, is_cancelled)
                finally:
                    stop.set()
                    if process.poll() is None:
                        process.kill()
                    process.wait()
                    reader.join()
                    process.stdout.close()
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def _lines(self, process, lines, errors, is_cancelled: CancelCheck) -> Iterator[str]:
        last_output = time.monotonic()
        while True:
            if is_cancelled():
                raise OperationCancelled("Analysis cancelled.")
            try:
                line = lines.get(timeout=0.1)
            except queue.Empty:
                if time.monotonic() - last_output > self._idle_timeout_s:
                    raise ToolError(
                        f"TShark produced no output for {self._idle_timeout_s:g} s and was stopped."
                    ) from None
                continue
            if line is None:
                break
            yield line.decode("utf-8", "replace")
            # Time spent by the consumer must not count as TShark being idle.
            last_output = time.monotonic()

        try:
            code = process.wait(timeout=self._idle_timeout_s)
        except subprocess.TimeoutExpired:
            raise ToolError("TShark closed its output but did not exit.") from None
        if code != 0:
            errors.seek(0)
            message = errors.read(_STDERR_LIMIT).decode("utf-8", "replace").strip()
            raise ToolError(f"TShark exited with code {code}: {message}")


def _pump(stream, lines: queue.Queue, stop: threading.Event) -> None:
    """Move output into a bounded queue so both sides can be interrupted."""

    def put(item: bytes | None) -> bool:
        while not stop.is_set():
            try:
                lines.put(item, timeout=0.1)
                return True
            except queue.Full:
                continue
        return False

    for line in stream:
        if not put(line):
            return
    put(None)
