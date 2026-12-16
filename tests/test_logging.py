from __future__ import annotations

import json
import logging
from pathlib import Path

from netforensics.logging_setup import LOGGER_NAME, configure_logging


def _flush() -> None:
    for handler in logging.getLogger(LOGGER_NAME).handlers:
        handler.flush()


def test_writes_json_lines_with_context(tmp_path: Path) -> None:
    log_file = configure_logging(tmp_path / "logs", "DEBUG")
    logging.getLogger(f"{LOGGER_NAME}.test").info("hello", extra={"case_id": "c1"})
    _flush()
    record = json.loads(log_file.read_text(encoding="utf-8").strip().splitlines()[-1])
    assert record["message"] == "hello"
    assert record["level"] == "INFO"
    assert record["context"] == {"case_id": "c1"}
    assert record["ts_utc"].endswith("+00:00")


def test_reconfiguring_does_not_duplicate_handlers(tmp_path: Path) -> None:
    configure_logging(tmp_path / "a")
    configure_logging(tmp_path / "b")
    assert len(logging.getLogger(LOGGER_NAME).handlers) == 2


def test_exceptions_are_serialized(tmp_path: Path) -> None:
    log_file = configure_logging(tmp_path / "logs")
    try:
        raise ValueError("bad input")
    except ValueError:
        logging.getLogger(LOGGER_NAME).exception("failure")
    _flush()
    record = json.loads(log_file.read_text(encoding="utf-8").strip().splitlines()[-1])
    assert "ValueError: bad input" in record["exception"]
