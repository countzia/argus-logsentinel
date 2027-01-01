from __future__ import annotations

from pathlib import Path

import pytest

from argus.config import load_config
from argus.rules import load_rules

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def config():
    return load_config()


@pytest.fixture
def rules():
    return load_rules()


@pytest.fixture
def repo_root() -> Path:
    return ROOT
