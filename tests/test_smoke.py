"""Basic package smoke test."""

from __future__ import annotations

import maynot


def test_version_defined() -> None:
    assert maynot.__version__ == "0.1.0"
