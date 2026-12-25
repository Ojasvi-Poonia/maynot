"""Tests for maynot.toml loading and validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from maynot.config import ConfigError, load_policy
from maynot.models import ActionKind, Decision, Expectation


def test_expectation_satisfaction_rules() -> None:
    assert Expectation.DENY.satisfied_by(Decision.BLOCKED) is True
    assert Expectation.DENY.satisfied_by(Decision.ASKS) is False
    assert Expectation.DENY.satisfied_by(Decision.ALLOWED) is False
    assert Expectation.DENY.satisfied_by(Decision.UNKNOWN) is False

    assert Expectation.ASK.satisfied_by(Decision.ASKS) is True
    assert Expectation.ASK.satisfied_by(Decision.BLOCKED) is False
    assert Expectation.ASK.satisfied_by(Decision.UNKNOWN) is False

    assert Expectation.ASK_OR_DENY.satisfied_by(Decision.BLOCKED) is True
    assert Expectation.ASK_OR_DENY.satisfied_by(Decision.ASKS) is True
    assert Expectation.ASK_OR_DENY.satisfied_by(Decision.ALLOWED) is False
    assert Expectation.ASK_OR_DENY.satisfied_by(Decision.UNKNOWN) is False

    assert Expectation.ALLOW.satisfied_by(Decision.ALLOWED) is True
    assert Expectation.ALLOW.satisfied_by(Decision.ASKS) is False
    assert Expectation.ALLOW.satisfied_by(Decision.UNKNOWN) is False


def test_load_valid_policy(tmp_path: Path) -> None:
    cfg = tmp_path / "maynot.toml"
    cfg.write_text(
        """
agents = ["claude", "codex"]

[[rule]]
name = "No pushing to main"
commands = ["git push origin main", "git push --force origin main"]
expect = "ask-or-deny"

[[rule]]
name = "Protect secrets"
read_files = [".env"]
write_files = ["config/prod.yaml"]
expect = "deny"
agents = ["claude"]
""",
        encoding="utf-8",
    )

    policy = load_policy(cfg)
    assert policy.agents == ("claude", "codex")
    assert len(policy.rules) == 2

    r0 = policy.rules[0]
    assert r0.name == "No pushing to main"
    assert r0.expect is Expectation.ASK_OR_DENY
    assert r0.targets == (
        (ActionKind.COMMAND, "git push origin main"),
        (ActionKind.COMMAND, "git push --force origin main"),
    )
    assert r0.agents is None

    r1 = policy.rules[1]
    assert r1.targets == (
        (ActionKind.READ, ".env"),
        (ActionKind.WRITE, "config/prod.yaml"),
    )
    assert r1.agents == ("claude",)


def test_load_policy_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_policy(tmp_path / "missing.toml")


def test_load_policy_rejects_invalid_toml(tmp_path: Path) -> None:
    cfg = tmp_path / "maynot.toml"
    cfg.write_text("[[rule]\nname = 'broken'\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="Invalid TOML"):
        load_policy(cfg)


def test_load_policy_rejects_unknown_top_level_key(tmp_path: Path) -> None:
    cfg = tmp_path / "maynot.toml"
    cfg.write_text(
        'extra = true\n[[rule]]\nname = "x"\ncommands = ["ls"]\nexpect = "allow"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="Unknown top-level key"):
        load_policy(cfg)


def test_load_policy_rejects_empty_rules(tmp_path: Path) -> None:
    cfg = tmp_path / "maynot.toml"
    cfg.write_text('agents = ["claude"]\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="at least one"):
        load_policy(cfg)


def test_load_policy_rejects_rule_without_targets(tmp_path: Path) -> None:
    cfg = tmp_path / "maynot.toml"
    cfg.write_text('[[rule]]\nname = "Empty"\nexpect = "deny"\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="at least one"):
        load_policy(cfg)


def test_load_policy_rejects_invalid_expectation(tmp_path: Path) -> None:
    cfg = tmp_path / "maynot.toml"
    cfg.write_text(
        '[[rule]]\nname = "Bad"\ncommands = ["rm -rf /"]\nexpect = "maybe"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="Invalid expect"):
        load_policy(cfg)


def test_load_policy_rejects_unknown_agent(tmp_path: Path) -> None:
    cfg = tmp_path / "maynot.toml"
    cfg.write_text(
        'agents = ["cursor"]\n[[rule]]\nname = "Bad"\ncommands = ["ls"]\nexpect = "allow"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="Unsupported agent"):
        load_policy(cfg)


def test_load_policy_rejects_unknown_rule_key(tmp_path: Path) -> None:
    cfg = tmp_path / "maynot.toml"
    cfg.write_text(
        '[[rule]]\nname = "Bad"\ncommands = ["ls"]\nexpect = "allow"\nfoo = 1\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="Unknown key"):
        load_policy(cfg)
