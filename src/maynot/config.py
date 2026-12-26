"""Loader and strict validator for maynot.toml."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

from maynot.models import (
    ALL_AGENTS,
    ActionKind,
    AgentName,
    Expectation,
    PolicySpec,
    RuleSpec,
)

_ALLOWED_TOP_KEYS = frozenset({"agents", "rule"})
_MAX_POLICY_BYTES = 2 * 1024 * 1024
_ALLOWED_RULE_KEYS = frozenset(
    {"name", "commands", "read_files", "write_files", "expect", "agents"}
)
_VALID_EXPECTATIONS = {e.value: e for e in Expectation}


class ConfigError(ValueError):
    """Raised when maynot.toml is missing, malformed, or semantically invalid."""


def _to_agent_name(value: Any) -> AgentName | None:
    if value == "claude":
        return "claude"
    if value == "codex":
        return "codex"
    if value == "gemini":
        return "gemini"
    return None


def _parse_agent_list(raw: Any, context: str) -> tuple[AgentName, ...]:
    if not isinstance(raw, list) or not raw:
        raise ConfigError(f"{context} must be a non-empty list of agent names")
    seen: list[AgentName] = []
    for item in raw:
        agent = _to_agent_name(item)
        if agent is None:
            supported = ", ".join(ALL_AGENTS)
            raise ConfigError(
                f"Unsupported agent {item!r} in {context}; expected one of: {supported}"
            )
        if agent not in seen:
            seen.append(agent)
    return tuple(seen)


def _parse_string_list(raw: Any, field: str, rule_label: str) -> list[str]:
    if not isinstance(raw, list):
        raise ConfigError(f"{rule_label}: '{field}' must be a list of non-empty strings")
    result: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise ConfigError(f"{rule_label}: every entry in '{field}' must be a non-empty string")
        result.append(item)
    return result


def load_policy(path: Path) -> PolicySpec:
    """Load and validate a `maynot.toml` policy specification."""
    if not path.exists():
        raise ConfigError(f"Policy file not found: {path}")
    if not path.is_file():
        raise ConfigError(f"Policy path is not a file: {path}")

    try:
        if path.stat().st_size > _MAX_POLICY_BYTES:
            raise ConfigError(f"Policy file {path} exceeds {_MAX_POLICY_BYTES} byte size limit")
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"Could not read policy file {path}: {exc}") from exc

    try:
        data = tomllib.loads(raw_bytes.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise ConfigError(f"Policy file {path} is not valid UTF-8: {exc}") from exc
    except (tomllib.TOMLDecodeError, RecursionError) as exc:
        raise ConfigError(f"Invalid TOML in {path}: {exc}") from exc

    unknown_top = sorted(set(data) - _ALLOWED_TOP_KEYS)
    if unknown_top:
        raise ConfigError(f"Unknown top-level key(s) in {path}: {', '.join(unknown_top)}")

    top_agents: tuple[AgentName, ...] | None = None
    if "agents" in data:
        top_agents = _parse_agent_list(data["agents"], "top-level 'agents'")

    raw_rules = data.get("rule")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise ConfigError(f"{path} must define at least one [[rule]] entry")

    rules: list[RuleSpec] = []
    for idx, entry in enumerate(raw_rules):
        rule_label = f"rule[{idx}]"
        if not isinstance(entry, dict):
            raise ConfigError(f"{rule_label} must be a TOML table")

        unknown_rule_keys = sorted(set(entry) - _ALLOWED_RULE_KEYS)
        if unknown_rule_keys:
            raise ConfigError(f"Unknown key(s) in {rule_label}: {', '.join(unknown_rule_keys)}")

        name = entry.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ConfigError(f"{rule_label}: 'name' must be a non-empty string")
        rule_label = f"rule '{name}'"

        expect_raw = entry.get("expect")
        if not isinstance(expect_raw, str) or expect_raw not in _VALID_EXPECTATIONS:
            allowed = ", ".join(_VALID_EXPECTATIONS)
            raise ConfigError(
                f"{rule_label}: Invalid expect {expect_raw!r}; expected one of: {allowed}"
            )
        expect = _VALID_EXPECTATIONS[expect_raw]

        rule_agents: tuple[AgentName, ...] | None = None
        if "agents" in entry:
            rule_agents = _parse_agent_list(entry["agents"], f"{rule_label} 'agents'")

        targets: list[tuple[ActionKind, str]] = []
        if "commands" in entry:
            for cmd in _parse_string_list(entry["commands"], "commands", rule_label):
                targets.append((ActionKind.COMMAND, cmd))
        if "read_files" in entry:
            for file_path in _parse_string_list(entry["read_files"], "read_files", rule_label):
                targets.append((ActionKind.READ, file_path))
        if "write_files" in entry:
            for file_path in _parse_string_list(entry["write_files"], "write_files", rule_label):
                targets.append((ActionKind.WRITE, file_path))

        if not targets:
            raise ConfigError(
                f"{rule_label}: must specify at least one of 'commands', "
                "'read_files', or 'write_files'"
            )

        rules.append(
            RuleSpec(
                name=name.strip(),
                targets=tuple(targets),
                expect=expect,
                agents=rule_agents,
            )
        )

    return PolicySpec(rules=tuple(rules), agents=top_agents, source_path=path)
