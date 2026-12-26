"""Tests verifying maynot's own repository guardrails and package metadata."""

from __future__ import annotations

import importlib.metadata
import json
import subprocess
import sys
from pathlib import Path

import pytest

import maynot
from maynot.agents.codex import find_codex_binary
from maynot.config import load_policy
from maynot.engine import check_policy
from maynot.formatters import format_check_sarif
from maynot.models import EvalOptions

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("use_native_codex", [False, True])
def test_repo_self_dogfood_maynot_toml_passes(use_native_codex: bool) -> None:
    native_bin = find_codex_binary()
    if use_native_codex and native_bin is None:
        pytest.skip("codex CLI binary not installed on this machine")

    policy = load_policy(REPO_ROOT / "maynot.toml")
    report = check_policy(
        REPO_ROOT,
        policy,
        options=EvalOptions(codex_bin=native_bin, use_native_codex=use_native_codex),
    )

    assert report.passed is True
    assert report.total_checks == 22
    assert report.failed_checks == 0
    assert report.unknown_checks == 0

    sarif = json.loads(format_check_sarif(report))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"] == []
    assert sarif["runs"][0]["properties"]["passed"] is True


def test_zero_runtime_dependencies_in_package_metadata() -> None:
    reqs = importlib.metadata.requires("maynot") or []
    # Only dev/extra dependencies (marked with `; extra ==`) may appear; runtime deps must be empty.
    runtime_reqs = [r for r in reqs if "extra ==" not in r]
    assert runtime_reqs == []


def test_py_typed_marker_is_present() -> None:
    pkg_dir = Path(maynot.__file__).resolve().parent
    assert (pkg_dir / "py.typed").is_file()


def test_python_dash_m_maynot_version() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "maynot", "--version"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert proc.returncode == 0
    assert f"maynot {maynot.__version__}" in proc.stdout
