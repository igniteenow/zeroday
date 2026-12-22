"""Shared test fixtures.

Redirect ``Path.home()`` to a per-test temp dir so the skill library and
knowledge store (which default to ``~/.zeroday/...``) never touch the real
home directory during tests. Mirrors the hermetic-home pattern.
"""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _hermetic_home(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    yield
