"""Run Zeek on a capture file, natively or through WSL2 on Windows.

Zeek gets an argument list (never a shell) and writes JSON logs into a
throwaway directory. ``-C`` ignores checksums (captures taken on the sending
host often carry unfilled ones) and ``-D`` makes connection IDs reproducible.
Stopping ``wsl.exe`` also stops the Zeek process inside the distribution.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from netforensics.core.errors import OperationCancelled, ToolError
from netforensics.core.evidence.hashing import CancelCheck, never_cancelled

MINIMUM_MAJOR = 6
TESTED_MAJOR = 9
_QUERY_TIMEOUT_S = 90.0  # A stopped WSL virtual machine takes a while to start.
_BASE_TIMEOUT_S = 600.0
_SECONDS_PER_MB = 2.0
_STDERR_LIMIT = 2000
_VERSION = re.compile(r"zeek version (\d+)\.(\d+)\.(\d+)")

ARGUMENTS = ("-C", "-D")
REDEFS = ("LogAscii::use_json=T",)


@dataclass(frozen=True, slots=True)
class ZeekVersion:
    major: int
    minor: int
    patch: int
    distro: str | None = None

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"

    @property
    def tested(self) -> bool:
        return self.major == TESTED_MAJOR


@dataclass(frozen=True, slots=True)
class ZeekOutput:
    log_dir: Path
    error: str | None
    """Set when Zeek failed; the logs may then be partial or absent."""


def _environment() -> dict[str, str]:
    # Without WSL_UTF8 the messages of wsl.exe itself are UTF-16.
    return dict(os.environ, WSL_UTF8="1")


def _creation_flags() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0)


class Zeek:
    def __init__(
        self,
        command: Sequence[str],
        wsl: Sequence[str] | None = None,
        timeout_s: float | None = None,
    ) -> None:
        """``command`` runs Zeek; with ``wsl`` it is executed inside that launcher."""
        self._command = list(command)
        self._wsl = None if wsl is None else list(wsl)
        self._timeout_s = timeout_s

    @property
    def description(self) -> str:
        return " ".join([*(self._wsl or []), *self._command])

    def _argv(self, program: Sequence[str], cwd: Path | None = None) -> list[str]:
        if self._wsl is None:
            return list(program)
        directory = [] if cwd is None else ["--cd", str(cwd)]
        return [*self._wsl, *directory, "--exec", *program]

    def _query(self, program: Sequence[str]) -> str:
        try:
            done = subprocess.run(  # noqa: S603 - argument list, no shell
                self._argv(program),
                capture_output=True,
                timeout=_QUERY_TIMEOUT_S,
                creationflags=_creation_flags(),
                env=_environment(),
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ToolError(f"Zeek cannot be run: {exc}") from exc
        if done.returncode != 0:
            message = (done.stderr or done.stdout).decode("utf-8", "replace").strip()
            raise ToolError(f"Zeek cannot be run: {message[:_STDERR_LIMIT]}")
        return done.stdout.decode("utf-8", "replace").strip()

    def version(self) -> ZeekVersion:
        match = _VERSION.search(self._query([*self._command, "--version"]))
        if not match:
            raise ToolError("The configured program did not report a Zeek version.")
        distro = None
        if self._wsl is not None:
            distro = self._query(["/usr/bin/printenv", "WSL_DISTRO_NAME"]) or None
        version = ZeekVersion(*(int(part) for part in match.groups()), distro=distro)
        if version.major < MINIMUM_MAJOR:
            raise ToolError(f"Zeek {version} is too old; {MINIMUM_MAJOR}.0 or newer is needed.")
        return version

    def _capture_argument(self, capture: Path) -> str:
        if self._wsl is None:
            return str(capture)
        return self._query(["/usr/bin/wslpath", "-a", str(capture)])

    @contextmanager
    def analyze(
        self, capture: Path, temp_root: Path, is_cancelled: CancelCheck = never_cancelled
    ) -> Iterator[ZeekOutput]:
        """Run to completion, then yield the logs, which are removed afterwards."""
        temp_root.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix="zeek-", dir=temp_root))
        try:
            source = self._capture_argument(capture)
            program = [*self._command, *ARGUMENTS, "-r", source, *REDEFS]
            timeout = self._timeout_s
            if timeout is None:
                timeout = _BASE_TIMEOUT_S + capture.stat().st_size / 1e6 * _SECONDS_PER_MB
            error = self._run(self._argv(program, work), work, timeout, is_cancelled)
            yield ZeekOutput(work, error)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def _run(
        self,
        argv: list[str],
        work: Path,
        timeout_s: float,
        is_cancelled: Callable[[], bool],
    ) -> str | None:
        with (work / "stderr.txt").open("w+b") as errors:
            try:
                process = subprocess.Popen(  # noqa: S603 - argument list, no shell
                    argv,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=errors,
                    cwd=work,
                    env=_environment(),
                    creationflags=_creation_flags(),
                )
            except OSError as exc:
                raise ToolError(f"Zeek cannot be started: {exc}") from exc
            deadline = time.monotonic() + timeout_s
            try:
                while True:
                    if is_cancelled():
                        raise OperationCancelled("Analysis cancelled.")
                    try:
                        code = process.wait(timeout=0.1)
                        break
                    except subprocess.TimeoutExpired:
                        if time.monotonic() > deadline:
                            raise ToolError(
                                f"Zeek did not finish within {timeout_s:.0f} s and was stopped."
                            ) from None
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
            if code == 0:
                return None
            errors.seek(0)
            message = errors.read(_STDERR_LIMIT).decode("utf-8", "replace").strip()
            return f"Zeek exited with code {code}: {message}"


def locate_zeek(path: str, distro: str | None = None) -> Zeek:
    """Zeek inside WSL on Windows (using the system wsl.exe), else a local one."""
    if sys.platform != "win32":
        return Zeek([path])
    wsl = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "wsl.exe"
    if not wsl.is_file():
        raise ToolError("WSL is not installed; Zeek runs inside WSL2 on Windows.")
    return Zeek([path], wsl=[str(wsl), *(["-d", distro] if distro else [])])
