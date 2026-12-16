"""Shared fixtures. Tests never touch the real user configuration or data."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

# Headless Qt for CI and for running tests without a visible window.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from netforensics.storage.database import Database


@pytest.fixture
def isolated_env(tmp_path: Path) -> dict[str, str]:
    """An environment mapping that points config and data into tmp_path."""
    return {
        "NETFORENSICS_CONFIG_DIR": str(tmp_path / "config"),
        "NETFORENSICS_DATA_DIR": str(tmp_path / "data"),
    }


@pytest.fixture
def database(tmp_path: Path) -> Database:
    db = Database(tmp_path / "test.db")
    db.migrate()
    return db
