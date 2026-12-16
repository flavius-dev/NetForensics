"""Ask an external tool for its version, to check the settings that point to it."""

from __future__ import annotations

from netforensics.config import settings as config
from netforensics.core.engines.tshark import TShark, find_tshark
from netforensics.core.engines.zeek import locate_zeek
from netforensics.core.errors import ToolError

_SOURCE = "the Settings screen"


def probe_tshark(path_text: str) -> str:
    """``path_text`` empty means: search for TShark, as an analysis would."""
    text = path_text.strip()
    try:
        configured = config.validate_tool_path(text, _SOURCE) if text else None
    except config.ConfigError as exc:
        raise ToolError(str(exc)) from exc
    executable = find_tshark(configured)
    version = TShark([str(executable)]).version()
    note = "" if version.tested else " (this major version has not been tested)"
    return f"TShark {version} works: {executable}{note}"


def probe_zeek(path_text: str, distro_text: str) -> str:
    path = path_text.strip() or config.DEFAULT_ZEEK_PATH
    distro = distro_text.strip()
    try:
        path = config.validate_zeek_path(path, _SOURCE)
        if distro:
            distro = config.validate_distro(distro, _SOURCE)
    except config.ConfigError as exc:
        raise ToolError(str(exc)) from exc
    version = locate_zeek(path, distro or None).version()
    where = f" in WSL distribution {version.distro}" if version.distro else ""
    return f"Zeek {version.major}.{version.minor}.{version.patch} works{where}: {path}"
