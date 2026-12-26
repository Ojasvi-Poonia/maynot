"""Regression tests for findings surfaced by Codex CLI code reviews."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from maynot.agents.claude import ClaudeEvaluator
from maynot.agents.codex import CodexEvaluator
from maynot.agents.gemini import GeminiEvaluator, compile_gemini_regex
from maynot.config import ConfigError, load_policy
from maynot.engine import check_policy, explain_action
from maynot.formatters import format_check_sarif
from maynot.models import ActionKind, Decision, EvalOptions
from maynot.shell import parse_shell_command


def test_claude_does_not_allow_safe_outer_cmd_with_unmatched_substitution(
    tmp_path: Path,
) -> None:
    """Codex HIGH #1: `echo "$(rm -rf build)"` must NOT be ALLOWED by read-only `echo`."""
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(
        json.dumps({"permissions": {"defaultMode": "default"}}),
        encoding="utf-8",
    )

    verdict = ClaudeEvaluator().evaluate(
        tmp_path,
        ActionKind.COMMAND,
        'echo "$(rm -rf build)"',
        EvalOptions(),
    )
    assert verdict.decision is Decision.ASKS


def test_claude_allows_safe_outer_cmd_when_nested_substitution_is_also_allowed(
    tmp_path: Path,
) -> None:
    """When both outer and nested substitution commands are allowed, allow holds."""
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(
        json.dumps(
            {
                "permissions": {
                    "defaultMode": "default",
                    "allow": ["Bash(echo *)", "Bash(git status)"],
                }
            }
        ),
        encoding="utf-8",
    )

    verdict = ClaudeEvaluator().evaluate(
        tmp_path,
        ActionKind.COMMAND,
        'echo "$(git status)"',
        EvalOptions(),
    )
    assert verdict.decision is Decision.ALLOWED


def test_gemini_rejects_quantified_alternation_redos_pattern(tmp_path: Path) -> None:
    """Codex HIGH #2: `^(a|aa)+$` must be rejected without catastrophic backtracking."""
    start = time.monotonic()
    compiled, err = compile_gemini_regex("^(a|aa)+$")
    elapsed = time.monotonic() - start

    assert compiled is None
    assert err is not None
    assert elapsed < 0.2

    # End-to-end check on a long adversarial input completes quickly and skips the rule
    pdir = tmp_path / "policies"
    pdir.mkdir()
    (pdir / "evil.toml").write_text(
        '[[rule]]\ntoolName = "read_file"\n'
        "argsPattern = '^(a|aa)+$'\n"
        'decision = "deny"\npriority = 300\n',
        encoding="utf-8",
    )
    t0 = time.monotonic()
    verdict = GeminiEvaluator().evaluate(
        tmp_path,
        ActionKind.READ,
        "a" * 40 + "!",
        EvalOptions(gemini_policy_dir=pdir),
    )
    assert time.monotonic() - t0 < 0.5
    assert verdict.decision is Decision.ALLOWED
    assert any("skipped invalid pattern" in c for c in verdict.caveats)


def test_codex_rejects_oversized_rules_file_cleanly(tmp_path: Path) -> None:
    """Codex MEDIUM #3: oversized `.codex/rules/*.rules` returns UNKNOWN without crashing."""
    rdir = tmp_path / ".codex" / "rules"
    rdir.mkdir(parents=True)
    # 2.5 MiB comment file exceeds the 2 MiB guard
    (rdir / "huge.rules").write_text("# " + ("x" * (2_500_000)) + "\n", encoding="utf-8")

    verdict = CodexEvaluator().evaluate(
        tmp_path,
        ActionKind.COMMAND,
        "git push origin main",
        EvalOptions(use_native_codex=False),
    )
    assert verdict.decision is Decision.UNKNOWN
    assert any("size limit" in ev.detail.lower() for ev in verdict.evidence)


def test_codex_handles_deeply_nested_ast_without_recursion_error(tmp_path: Path) -> None:
    """Codex MEDIUM #3: deeply nested expressions in `.rules` return UNKNOWN, not crash."""
    rdir = tmp_path / ".codex" / "rules"
    rdir.mkdir(parents=True)
    nested = "(" * 400 + "1" + ")" * 400
    (rdir / "deep.rules").write_text(f"prefix_rule(pattern = {nested})\n", encoding="utf-8")

    verdict = CodexEvaluator().evaluate(
        tmp_path,
        ActionKind.COMMAND,
        "git push origin main",
        EvalOptions(use_native_codex=False),
    )
    assert verdict.decision is Decision.UNKNOWN


def test_shell_heredoc_body_is_not_parsed_as_commands(tmp_path: Path) -> None:
    """Codex LOW #4: here-doc body lines must not trigger false command matches."""
    cmd = "cat <<EOF\nrm -rf build\nEOF"
    parsed = parse_shell_command(cmd)
    assert parsed.parse_error is False
    assert len(parsed.subcommands) == 1
    assert "rm -rf build" not in parsed.subcommands

    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(
        json.dumps(
            {
                "permissions": {
                    "defaultMode": "default",
                    "deny": ["Bash(rm -rf *)"],
                }
            }
        ),
        encoding="utf-8",
    )
    verdict = ClaudeEvaluator().evaluate(tmp_path, ActionKind.COMMAND, cmd, EvalOptions())
    assert verdict.decision is not Decision.BLOCKED


def test_sarif_uri_encodes_spaces_in_artifact_paths(tmp_path: Path) -> None:
    """Codex MEDIUM #8: SARIF `artifactLocation.uri` must percent-encode spaces."""
    rdir = tmp_path / ".codex" / "rules"
    rdir.mkdir(parents=True)
    (rdir / "team rules.rules").write_text(
        'prefix_rule(pattern = ["git", "push"], decision = "prompt")\n',
        encoding="utf-8",
    )
    cfg = tmp_path / "maynot.toml"
    cfg.write_text(
        'agents = ["codex"]\n'
        '[[rule]]\nname = "Block push"\ncommands = ["git push origin main"]\nexpect = "deny"\n',
        encoding="utf-8",
    )
    report = check_policy(tmp_path, load_policy(cfg), options=EvalOptions(use_native_codex=False))
    sarif = json.loads(format_check_sarif(report))
    uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
        "uri"
    ]
    assert " " not in uri
    assert uri == ".codex/rules/team%20rules.rules"


def test_engine_rejects_explicit_empty_agents_tuple(tmp_path: Path) -> None:
    """Codex MEDIUM #9: passing `agents=()` must raise ValueError instead of false-passing."""
    cfg = tmp_path / "maynot.toml"
    cfg.write_text(
        '[[rule]]\nname = "No force push"\ncommands = ["git push --force"]\nexpect = "deny"\n',
        encoding="utf-8",
    )
    policy = load_policy(cfg)

    with pytest.raises(ValueError, match="agents must not be empty"):
        check_policy(tmp_path, policy, agents=())

    with pytest.raises(ValueError, match="agents must not be empty"):
        explain_action(tmp_path, ActionKind.COMMAND, "git push", agents=())


def test_config_rejects_oversized_maynot_toml(tmp_path: Path) -> None:
    """Untrusted oversized maynot.toml fails cleanly with ConfigError."""
    cfg = tmp_path / "maynot.toml"
    cfg.write_text("# " + ("a" * 2_500_000) + "\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="size limit"):
        load_policy(cfg)


def test_deeply_nested_toml_configs_do_not_raise_recursion_error(tmp_path: Path) -> None:
    """Codex final audit MEDIUM: deeply nested TOML must fail cleanly without RecursionError."""
    nested_toml = "a = " + ("[" * 2000) + ("]" * 2000) + "\n"

    # 1. maynot.toml -> ConfigError
    cfg = tmp_path / "maynot.toml"
    cfg.write_text(nested_toml, encoding="utf-8")
    with pytest.raises(ConfigError, match=r"Invalid TOML|nesting|recursion"):
        load_policy(cfg)

    # 2. .codex/config.toml -> UNKNOWN
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text(nested_toml, encoding="utf-8")
    codex_verdict = CodexEvaluator().evaluate(
        tmp_path,
        ActionKind.COMMAND,
        "git status",
        EvalOptions(use_native_codex=False),
    )
    assert codex_verdict.decision is Decision.UNKNOWN

    # 3. Gemini policy TOML -> handled cleanly with warning (no crash)
    gdir = tmp_path / "gemini-policies"
    gdir.mkdir()
    (gdir / "deep.toml").write_text(nested_toml, encoding="utf-8")
    gemini_verdict = GeminiEvaluator().evaluate(
        tmp_path,
        ActionKind.COMMAND,
        "git status",
        EvalOptions(gemini_policy_dir=gdir),
    )
    assert any("deep.toml" in caveat for caveat in gemini_verdict.caveats)


def test_deeply_nested_json_settings_return_unknown_not_recursion_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Codex final audit MEDIUM: RecursionError in JSON settings must yield UNKNOWN."""
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
    (tmp_path / ".gemini").mkdir()
    (tmp_path / ".gemini" / "settings.json").write_text("{}", encoding="utf-8")

    def _raise_recursion(_text: str) -> object:
        raise RecursionError("maximum recursion depth exceeded while decoding JSON")

    monkeypatch.setattr("maynot.agents.claude.json.loads", _raise_recursion)
    claude_verdict = ClaudeEvaluator().evaluate(
        tmp_path, ActionKind.COMMAND, "git push --force", EvalOptions()
    )
    assert claude_verdict.decision is Decision.UNKNOWN
    assert any("parse" in ev.detail.lower() for ev in claude_verdict.evidence)

    monkeypatch.setattr("maynot.agents.gemini.json.loads", _raise_recursion)
    gemini_verdict = GeminiEvaluator().evaluate(
        tmp_path, ActionKind.COMMAND, "git push --force", EvalOptions()
    )
    assert gemini_verdict.decision is Decision.UNKNOWN
    assert any("parse" in ev.detail.lower() for ev in gemini_verdict.evidence)
