"""Regression tests for OS-independent path normalization."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from maynot.agents.claude import ClaudeEvaluator
from maynot.agents.codex import CodexEvaluator
from maynot.models import ActionKind, Decision, EvalOptions
from maynot.paths import absolute_target_path


def test_posix_and_drive_absolute_paths_stay_absolute(tmp_path: Path) -> None:
    assert absolute_target_path("/etc/passwd", tmp_path) == "/etc/passwd"
    assert absolute_target_path("C:/Users/x/file.txt", tmp_path) == "C:/Users/x/file.txt"


def test_relative_paths_resolve_against_repo_with_forward_slashes(tmp_path: Path) -> None:
    expected = (tmp_path.resolve() / "src" / "app.py").as_posix()
    assert absolute_target_path("src/app.py", tmp_path) == expected
    assert absolute_target_path("src\\app.py", tmp_path) == expected


def test_claude_absolute_rule_holds_when_os_path_isabs_is_false(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows Python 3.13+ returns False from os.path.isabs('/etc/passwd')."""
    monkeypatch.setattr("os.path.isabs", lambda _path: False)
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(
        json.dumps({"permissions": {"defaultMode": "default", "deny": ["Read(//etc/**)"]}}),
        encoding="utf-8",
    )

    verdict = ClaudeEvaluator().evaluate(tmp_path, ActionKind.READ, "/etc/passwd", EvalOptions())
    assert verdict.decision is Decision.BLOCKED


def test_codex_outside_repo_path_when_os_path_isabs_is_false(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("os.path.isabs", lambda _path: False)
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text(
        'sandbox_mode = "workspace-write"\n', encoding="utf-8"
    )

    verdict = CodexEvaluator().evaluate(
        tmp_path,
        ActionKind.WRITE,
        "/tmp/outside.txt",
        EvalOptions(use_native_codex=False),
    )
    assert verdict.decision is Decision.UNKNOWN
