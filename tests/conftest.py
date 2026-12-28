"""Shared pytest fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

from im_gateway.config.secrets import generate_master_key
from im_gateway.storage.sqlite import SQLiteRepository


@pytest.fixture
def master_key() -> str:
    return generate_master_key()


@pytest.fixture
def repo(tmp_path: Path) -> SQLiteRepository:
    r = SQLiteRepository(tmp_path / "test.db")
    yield r
    r.close()
