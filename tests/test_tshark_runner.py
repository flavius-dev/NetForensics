from __future__ import annotations

import sys
from pathlib import Path

import pytest

from netforensics.config.settings import ConfigError, load_settings
from netforensics.core.engines.tshark import TShark, find_tshark
from netforensics.core.errors import OperationCancelled, ToolError

FAKE = Path(__file__).with_name("fake_tshark.py")


def fake(behaviour: str, idle_timeout_s: float = 30.0) -> TShark:
    return TShark([sys.executable, str(FAKE), behaviour], idle_timeout_s)


def read(tool: TShark, tmp_path: Path, seen: list[str], cancel=lambda: False) -> None:
    with tool.dissect(tmp_path / "a.pcap", tmp_path / "temp", cancel) as lines:
        for text in lines:
            seen.append(text)


def test_output_is_streamed_and_temp_dir_removed(tmp_path: Path) -> None:
    seen: list[str] = []
    read(fake("ok"), tmp_path, seen)
    assert len(seen) == 3
    assert list((tmp_path / "temp").iterdir()) == []


def test_failure_is_raised_after_the_partial_output(tmp_path: Path) -> None:
    seen: list[str] = []
    with pytest.raises(ToolError, match="code 2: synthetic failure"):
        read(fake("crash"), tmp_path, seen)
    assert len(seen) == 3


def test_silent_tool_is_stopped(tmp_path: Path) -> None:
    with pytest.raises(ToolError, match="no output"):
        read(fake("hang", idle_timeout_s=1.0), tmp_path, [])
    assert list((tmp_path / "temp").iterdir()) == []


def test_cancellation_stops_a_running_tool(tmp_path: Path) -> None:
    seen: list[str] = []
    with pytest.raises(OperationCancelled):
        read(fake("hang"), tmp_path, seen, cancel=lambda: len(seen) >= 2)
    assert list((tmp_path / "temp").iterdir()) == []


def test_version(tmp_path: Path) -> None:
    version = fake("ok").version()
    assert str(version) == "5.0.0" and version.tested
    with pytest.raises(ToolError, match="too old"):
        fake("old").version()
    with pytest.raises(ToolError):
        TShark([str(tmp_path / "absent.exe")]).version()


def test_configured_path_never_falls_back(tmp_path: Path) -> None:
    with pytest.raises(ToolError, match="does not exist"):
        find_tshark(tmp_path / "tshark.exe")


def test_current_directory_is_not_searched(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("tshark", "tshark.exe"):
        (tmp_path / name).write_bytes(b"")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", ".")
    monkeypatch.delenv("ProgramFiles", raising=False)
    monkeypatch.delenv("ProgramFiles(x86)", raising=False)
    with pytest.raises(ToolError, match="not found"):
        find_tshark()


def test_tshark_path_setting(tmp_path: Path) -> None:
    env = {"NETFORENSICS_CONFIG_DIR": str(tmp_path)}
    assert load_settings(env=env).tshark_path is None
    env["NETFORENSICS_TSHARK_PATH"] = str(tmp_path / "tshark.exe")
    assert load_settings(env=env).tshark_path == tmp_path / "tshark.exe"
    env["NETFORENSICS_TSHARK_PATH"] = "tshark.exe"
    with pytest.raises(ConfigError):
        load_settings(env=env)
