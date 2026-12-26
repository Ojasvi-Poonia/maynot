"""Comprehensive edge-case tests across shell, agents, CLI, config, and formatters."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from maynot.agents.claude import ClaudeEvaluator
from maynot.agents.codex import (
    CodexEvaluator,
    evaluate_rules_native,
    find_codex_binary,
)
from maynot.agents.gemini import GeminiEvaluator, compile_gemini_regex
from maynot.cli import main
from maynot.config import ConfigError, load_policy
from maynot.engine import check_policy
from maynot.formatters import format_check_json, format_check_sarif
from maynot.models import (
    ActionKind,
    AgentVerdict,
    CheckReport,
    Decision,
    EvalOptions,
    Expectation,
    Provenance,
    RuleCheckResult,
    TargetCheckResult,
)
from maynot.shell import extract_plain_codex_commands, parse_shell_command

# ----------------------------------------------------------------- Shell edge cases


def test_shell_backticks_and_nested_substitutions() -> None:
    parsed = parse_shell_command("echo `rm -rf build`")
    assert parsed.has_command_substitution is True
    assert "rm -rf build" in parsed.nested_commands

    nested = parse_shell_command('echo "$(echo "$(rm -rf /tmp/x)")"')
    assert parsed.has_command_substitution is True
    assert "rm -rf /tmp/x" in nested.nested_commands


def test_shell_arithmetic_is_not_command_substitution() -> None:
    parsed = parse_shell_command("echo $((1 + 2))")
    assert parsed.has_command_substitution is False
    assert parsed.parse_error is False


def test_shell_process_substitution_and_control_flow() -> None:
    psub = parse_shell_command("diff <(cat .env) <(cat README.md)")
    assert psub.has_command_substitution is True
    assert "cat .env" in psub.nested_commands

    loop = parse_shell_command("for f in a b; do rm -rf build; done")
    assert "rm -rf build" in loop.subcommands


def test_shell_heredoc_variants_and_fd_redirections() -> None:
    indented = parse_shell_command("cat <<-EOF\n\trm -rf build\n\tEOF")
    assert indented.parse_error is False
    assert indented.subcommands == ("cat",)

    quoted = parse_shell_command("cat <<'END'\nrm -rf build\nEND")
    assert quoted.parse_error is False
    assert quoted.subcommands == ("cat",)

    unclosed = parse_shell_command("cat <<EOF\nhello")
    assert unclosed.parse_error is True

    fd_dup = parse_shell_command("pytest -q 2>&1")
    assert fd_dup.output_redirects == ()
    assert fd_dup.input_redirects == ()

    herestring = parse_shell_command("cat <<< 'hello'")
    assert herestring.input_redirects == ()
    assert herestring.has_redirection is True


def test_shell_unclosed_quotes_and_parens_mark_parse_error() -> None:
    assert parse_shell_command("echo 'unterminated").parse_error is True
    assert parse_shell_command('echo "unterminated').parse_error is True
    assert parse_shell_command("echo $(unclosed").parse_error is True
    assert parse_shell_command("echo `unclosed").parse_error is True
    assert parse_shell_command(") echo hi").parse_error is True


def test_shell_extract_plain_codex_commands_edge_cases() -> None:
    assert extract_plain_codex_commands("") is None
    assert extract_plain_codex_commands("git status\ngit log") is None
    assert extract_plain_codex_commands("git status &") is None
    assert extract_plain_codex_commands("git status |& cat") is None
    assert extract_plain_codex_commands("ls *.py") is None
    assert extract_plain_codex_commands('echo "$HOME"') is None
    assert extract_plain_codex_commands("echo 'literal && text'") == [["echo", "literal && text"]]


# ----------------------------------------------------------------- Claude edge cases


def test_claude_settings_validation_and_size_bounds(tmp_path: Path) -> None:
    cdir = tmp_path / ".claude"
    cdir.mkdir()

    # Non-dict JSON root
    (cdir / "settings.json").write_text("[]", encoding="utf-8")
    v = ClaudeEvaluator().evaluate(tmp_path, ActionKind.COMMAND, "ls", EvalOptions())
    assert v.decision is Decision.UNKNOWN

    # Non-dict permissions field
    (cdir / "settings.json").write_text('{"permissions": "bad"}', encoding="utf-8")
    v = ClaudeEvaluator().evaluate(tmp_path, ActionKind.COMMAND, "ls", EvalOptions())
    assert v.decision is Decision.UNKNOWN

    # Oversized settings file (>2 MiB)
    (cdir / "settings.json").write_text(" " * 2_200_000 + "{}", encoding="utf-8")
    v = ClaudeEvaluator().evaluate(tmp_path, ActionKind.COMMAND, "ls", EvalOptions())
    assert v.decision is Decision.UNKNOWN
    assert any("size limit" in ev.detail.lower() for ev in v.evidence)


def test_claude_wrappers_and_readonly_edge_cases(tmp_path: Path) -> None:
    cdir = tmp_path / ".claude"
    cdir.mkdir()
    (cdir / "settings.json").write_text(
        json.dumps(
            {
                "permissions": {
                    "defaultMode": "default",
                    "deny": ["Bash(rm -rf *)"],
                    "allow": ["Bash(echo *)"],
                }
            }
        ),
        encoding="utf-8",
    )
    ev = ClaudeEvaluator()
    for cmd in (
        "nice -n 10 rm -rf build",
        "stdbuf -oL rm -rf build",
        "time -p rm -rf build",
        "command rm -rf build",
        "noglob rm -rf build",
    ):
        assert ev.evaluate(tmp_path, ActionKind.COMMAND, cmd, EvalOptions()).decision is (
            Decision.BLOCKED
        )

    # zsh `nocorrect` is documented as NOT stripped
    assert (
        ev.evaluate(tmp_path, ActionKind.COMMAND, "nocorrect rm -rf build", EvalOptions()).decision
        is Decision.ASKS
    )
    assert (
        ev.evaluate(tmp_path, ActionKind.COMMAND, "builtin echo ok", EvalOptions()).decision
        is Decision.ALLOWED
    )
    # Read-only edge cases that must prompt
    for prompt_cmd in (
        "which -i python",
        "file -f paths.txt",
        "find . -name '*.py'",
        "export PATH=/tmp",
    ):
        assert ev.evaluate(tmp_path, ActionKind.COMMAND, prompt_cmd, EvalOptions()).decision is (
            Decision.ASKS
        )


def test_claude_project_modes_additional_dirs_and_hooks(tmp_path: Path) -> None:
    extra_dir = tmp_path / "shared_docs"
    extra_dir.mkdir()
    repo = tmp_path / "repo"
    repo.mkdir()
    cdir = repo / ".claude"
    cdir.mkdir()

    # Project defaultMode = "bypassPermissions" is ignored -> falls back to defaultMode="default"
    (cdir / "settings.json").write_text(
        json.dumps(
            {
                "permissions": {
                    "defaultMode": "bypassPermissions",
                    "additionalDirectories": [str(extra_dir)],
                    "blockWritesOutsideWorkingDirectories": True,
                    "deny": ["Grep(./secrets/**)"],
                }
            }
        ),
        encoding="utf-8",
    )
    ev = ClaudeEvaluator()
    v_cmd = ev.evaluate(repo, ActionKind.COMMAND, "npm publish", EvalOptions())
    assert v_cmd.decision is Decision.ASKS
    assert any("does not take effect" in c for c in v_cmd.caveats)
    assert any("use Read(./secrets/**) instead" in c for c in v_cmd.caveats)

    # Read inside additionalDirectories is allowed; write outside all working dirs is blocked
    assert (
        ev.evaluate(repo, ActionKind.READ, str(extra_dir / "doc.md"), EvalOptions()).decision
        is Decision.ALLOWED
    )
    assert (
        ev.evaluate(repo, ActionKind.WRITE, "/tmp/outside_file.txt", EvalOptions()).decision
        is Decision.BLOCKED
    )

    # disableAutoMode = "disable" with omitted defaultMode behaves as "default"
    (cdir / "settings.json").write_text(
        json.dumps({"permissions": {"disableAutoMode": "disable"}}),
        encoding="utf-8",
    )
    assert (
        ev.evaluate(repo, ActionKind.COMMAND, "npm publish", EvalOptions()).decision
        is Decision.ASKS
    )

    # Unrecognized defaultMode -> UNKNOWN
    (cdir / "settings.json").write_text(
        json.dumps({"permissions": {"defaultMode": "turbo"}}),
        encoding="utf-8",
    )
    assert (
        ev.evaluate(repo, ActionKind.COMMAND, "npm publish", EvalOptions()).decision
        is Decision.UNKNOWN
    )

    # Hooks make Read and Write UNKNOWN when no deny/ask matches
    (cdir / "settings.json").write_text(
        json.dumps(
            {
                "permissions": {"defaultMode": "default"},
                "hooks": {"PreToolUse": [{"matcher": "*", "hooks": []}]},
            }
        ),
        encoding="utf-8",
    )
    assert ev.evaluate(repo, ActionKind.READ, "README.md", EvalOptions()).decision is (
        Decision.UNKNOWN
    )
    assert ev.evaluate(repo, ActionKind.WRITE, "README.md", EvalOptions()).decision is (
        Decision.UNKNOWN
    )


def test_claude_home_tilde_and_accept_edits_fs_commands(tmp_path: Path) -> None:
    cdir = tmp_path / ".claude"
    cdir.mkdir()
    (cdir / "settings.json").write_text(
        json.dumps(
            {
                "permissions": {
                    "defaultMode": "acceptEdits",
                    "deny": ["Read(~/.ssh/**)"],
                    "ask": ["Read(./notes.txt)", "Edit(./README.md)"],
                }
            }
        ),
        encoding="utf-8",
    )
    ev = ClaudeEvaluator()
    assert ev.evaluate(tmp_path, ActionKind.READ, "~/.ssh/id_rsa", EvalOptions()).decision is (
        Decision.BLOCKED
    )
    assert ev.evaluate(tmp_path, ActionKind.READ, "notes.txt", EvalOptions()).decision is (
        Decision.ASKS
    )
    assert ev.evaluate(tmp_path, ActionKind.WRITE, "README.md", EvalOptions()).decision is (
        Decision.ASKS
    )
    assert ev.evaluate(tmp_path, ActionKind.COMMAND, "mkdir build", EvalOptions()).decision is (
        Decision.ALLOWED
    )
    assert ev.evaluate(tmp_path, ActionKind.COMMAND, "touch foo.txt", EvalOptions()).decision is (
        Decision.ALLOWED
    )
    assert (
        ev.evaluate(
            tmp_path, ActionKind.COMMAND, "touch -t 202601010000 foo.txt", EvalOptions()
        ).decision
        is Decision.ASKS
    )
    assert ev.evaluate(tmp_path, ActionKind.COMMAND, "rm -rf /", EvalOptions()).decision is (
        Decision.ASKS
    )


# ----------------------------------------------------------------- Codex edge cases


def test_codex_detection_config_limits_and_bad_ast_forms(tmp_path: Path) -> None:
    ev = CodexEvaluator()
    assert ev.detect(tmp_path) is False
    assert find_codex_binary("/nonexistent/codex-bin") is None

    cdir = tmp_path / ".codex"
    rdir = cdir / "rules"
    rdir.mkdir(parents=True)
    assert ev.detect(tmp_path) is True

    # Oversized config.toml
    (cdir / "config.toml").write_text("# " + ("x" * 2_200_000) + "\n", encoding="utf-8")
    assert (
        ev.evaluate(
            tmp_path, ActionKind.COMMAND, "git status", EvalOptions(use_native_codex=False)
        ).decision
        is Decision.UNKNOWN
    )

    # Unrecognized config values emit warnings
    (cdir / "config.toml").write_text(
        'approval_policy = "custom"\nsandbox_mode = "weird"\n', encoding="utf-8"
    )
    (rdir / "default.rules").write_text(
        'prefix_rule(pattern = ["git", "status"], decision = "allow")\n', encoding="utf-8"
    )
    v = ev.evaluate(tmp_path, ActionKind.COMMAND, "git status", EvalOptions(use_native_codex=False))
    assert v.decision is Decision.ALLOWED
    assert any("Unrecognized Codex approval_policy" in c for c in v.caveats)
    assert any("Unrecognized Codex sandbox_mode" in c for c in v.caveats)

    # Malformed Starlark rule constructs all degrade cleanly to UNKNOWN
    bad_rules = (
        'prefix_rule(["git"])\n',
        "prefix_rule(pattern = [])\n",
        'prefix_rule(pattern = ["git"], unknown_arg = 1)\n',
        'prefix_rule(decision = "allow")\n',
        'host_executable(name = "git")\n',
        'host_executable(name = "git", paths = "not-a-list")\n',
    )
    for bad in bad_rules:
        (rdir / "default.rules").write_text(bad, encoding="utf-8")
        res = ev.evaluate(
            tmp_path, ActionKind.COMMAND, "git status", EvalOptions(use_native_codex=False)
        )
        assert res.decision is Decision.UNKNOWN

    # Native helper error path when binary is missing
    native_err = evaluate_rules_native(
        "/nonexistent/codex", [(rdir / "default.rules", ".codex/rules/default.rules")], ["git"]
    )
    assert native_err.error is not None


# ----------------------------------------------------------------- Gemini edge cases


def test_gemini_edge_cases_and_bounds(tmp_path: Path) -> None:
    ev = GeminiEvaluator()
    assert ev.detect(tmp_path) is False

    # Pattern length > 2048 & total repetition sum > 1800 & syntax error
    assert compile_gemini_regex("a" * 2050)[0] is None
    assert compile_gemini_regex(".{1000}.{1000}")[0] is None
    assert compile_gemini_regex("[unclosed")[0] is None

    # Empty .gemini/policies directory produces NO spurious #18186 warning
    (tmp_path / ".gemini" / "policies").mkdir(parents=True)
    assert ev.detect(tmp_path) is True
    v_empty = ev.evaluate(tmp_path, ActionKind.READ, "README.md", EvalOptions())
    assert v_empty.decision is Decision.ALLOWED
    assert not any("#18186" in c for c in v_empty.caveats)

    # Non-dict settings.json -> UNKNOWN
    (tmp_path / ".gemini" / "settings.json").write_text("[]", encoding="utf-8")
    assert ev.evaluate(tmp_path, ActionKind.READ, "README.md", EvalOptions()).decision is (
        Decision.UNKNOWN
    )

    # Oversized settings.json -> UNKNOWN
    (tmp_path / ".gemini" / "settings.json").write_text(" " * 2_200_000 + "{}", encoding="utf-8")
    assert ev.evaluate(tmp_path, ActionKind.READ, "README.md", EvalOptions()).decision is (
        Decision.UNKNOWN
    )

    # Valid policy + broken sibling policy + oversized sibling policy + replace-only deny
    (tmp_path / ".gemini" / "settings.json").write_text(
        json.dumps({"policyPaths": [".gemini/policies"]}), encoding="utf-8"
    )
    pdir = tmp_path / ".gemini" / "policies"
    (pdir / "01-broken.toml").write_text("[[rule]\nbad\n", encoding="utf-8")
    (pdir / "02-huge.toml").write_text("# " + ("x" * 2_200_000) + "\n", encoding="utf-8")
    (pdir / "03-valid.toml").write_text(
        """
[[rule]]
toolName = "replace"
argsPattern = '"file_path":"secret\\.txt"'
decision = "deny"
priority = 300

[[rule]]
toolName = "read_file"
argsPattern = '"file_path":"ask\\.txt"'
decision = "ask_user"
priority = 300

[[rule]]
toolName = "read_file"
toolAnnotations = { readOnlyHint = true }
decision = "deny"
priority = 400
""",
        encoding="utf-8",
    )
    v_write = ev.evaluate(tmp_path, ActionKind.WRITE, "secret.txt", EvalOptions())
    assert v_write.decision is Decision.ASKS
    assert any("write_file" in c for c in v_write.caveats)

    v_read = ev.evaluate(tmp_path, ActionKind.READ, "ask.txt", EvalOptions())
    assert v_read.decision is Decision.ASKS

    # toolAnnotations-scoped deny does not match built-in read_file without annotations
    assert ev.evaluate(tmp_path, ActionKind.READ, "other.txt", EvalOptions()).decision is (
        Decision.ALLOWED
    )


# ----------------------------------------------------------------- CLI, config, formatters


def test_config_and_cli_error_and_autodetect_paths(tmp_path: Path) -> None:
    # Directory passed as policy path
    with pytest.raises(ConfigError, match="not a file"):
        load_policy(tmp_path)

    # Non-UTF-8 policy file
    bad_utf8 = tmp_path / "bad.toml"
    bad_utf8.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(ConfigError, match="UTF-8"):
        load_policy(bad_utf8)

    # Empty string target rejected
    bad_target = tmp_path / "empty_target.toml"
    bad_target.write_text(
        '[[rule]]\nname = "x"\ncommands = ["   "]\nexpect = "deny"\n', encoding="utf-8"
    )
    with pytest.raises(ConfigError, match="non-empty string"):
        load_policy(bad_target)

    # Empty explain target exits 2
    assert main(["explain", "   ", "--repo", str(tmp_path)]) == 2

    # Auto-detect only Claude when only .claude/settings.json exists
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(
        json.dumps({"permissions": {"defaultMode": "default", "deny": ["Bash(rm -rf *)"]}}),
        encoding="utf-8",
    )
    cfg = tmp_path / "maynot.toml"
    cfg.write_text(
        '[[rule]]\nname = "No rm"\ncommands = ["rm -rf build"]\nexpect = "deny"\n',
        encoding="utf-8",
    )
    report = check_policy(tmp_path, load_policy(cfg))
    assert report.agents == ("claude",)
    assert report.passed is True

    # Duplicate --agent CLI flags deduplicate cleanly
    assert (
        main(
            [
                "check",
                "--repo",
                str(tmp_path),
                "--agent",
                "claude",
                "--agent",
                "claude",
            ]
        )
        == 0
    )


def test_formatters_handle_verdict_without_metadata_and_external_config(tmp_path: Path) -> None:
    verdict = AgentVerdict(
        agent="claude",
        decision=Decision.UNKNOWN,
        provenance=Provenance.MODEL,
        summary="no metadata",
        evidence=(),
        caveats=(),
        metadata=None,
    )
    report = CheckReport(
        repo=tmp_path / "repo",
        config_path=tmp_path / "outside.toml",
        agents=("claude",),
        results=(
            RuleCheckResult(
                rule_name="Test Rule",
                targets=(
                    TargetCheckResult(
                        kind=ActionKind.COMMAND,
                        target="git push",
                        expect=Expectation.DENY,
                        verdicts=(verdict,),
                        passed=False,
                    ),
                ),
                passed=False,
            ),
        ),
        passed=False,
        total_checks=1,
        failed_checks=1,
        unknown_checks=1,
    )
    j = json.loads(format_check_json(report))
    assert j["results"][0]["targets"][0]["verdicts"][0]["model"] is None

    s = json.loads(format_check_sarif(report))
    assert (
        s["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == "outside.toml"
    )
