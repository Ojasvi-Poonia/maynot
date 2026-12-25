"""Core domain models for maynot."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Literal

AgentName = Literal["claude", "codex", "gemini"]
ALL_AGENTS: tuple[AgentName, ...] = ("claude", "codex", "gemini")

SCOPE_DISCLAIMER = (
    "Only the listed commands and paths were checked; permission rules match literal "
    "patterns and do not prove that an action is impossible."
)


class Decision(StrEnum):
    """Effective permission decision for an agent action."""

    BLOCKED = "blocked"
    ASKS = "asks"
    ALLOWED = "allowed"
    UNKNOWN = "unknown"


class Provenance(StrEnum):
    """Whether an answer came from the agent's own engine or from maynot's model."""

    AGENT = "from the agent"
    MODEL = "from our model"


class ActionKind(StrEnum):
    """Supported action types in v0.1."""

    COMMAND = "command"
    READ = "read"
    WRITE = "write"


class Expectation(StrEnum):
    """Expected enforcement outcome declared in maynot.toml."""

    DENY = "deny"
    ASK = "ask"
    ASK_OR_DENY = "ask-or-deny"
    ALLOW = "allow"

    def satisfied_by(self, decision: Decision) -> bool:
        """Return True iff *decision* satisfies this expectation.

        `Decision.UNKNOWN` never satisfies any expectation.
        """
        if decision is Decision.UNKNOWN:
            return False
        if self is Expectation.DENY:
            return decision is Decision.BLOCKED
        if self is Expectation.ASK:
            return decision is Decision.ASKS
        if self is Expectation.ASK_OR_DENY:
            return decision in (Decision.BLOCKED, Decision.ASKS)
        return decision is Decision.ALLOWED


@dataclass(frozen=True)
class ModelMetadata:
    """Version and primary-source documentation provenance for an evaluator."""

    agent: AgentName
    agent_version: str
    docs_date: str
    docs_urls: tuple[str, ...]
    engine_description: str


@dataclass(frozen=True)
class Evidence:
    """A concrete setting or rule that determined or influenced a verdict."""

    file: str
    location: str
    rule_text: str
    detail: str


@dataclass(frozen=True)
class AgentVerdict:
    """Result of evaluating one action against one agent's configuration."""

    agent: AgentName
    decision: Decision
    provenance: Provenance
    summary: str
    evidence: tuple[Evidence, ...] = ()
    caveats: tuple[str, ...] = ()
    metadata: ModelMetadata | None = None


@dataclass(frozen=True)
class RuleSpec:
    """A single [[rule]] entry loaded from maynot.toml."""

    name: str
    targets: tuple[tuple[ActionKind, str], ...]
    expect: Expectation
    agents: tuple[AgentName, ...] | None = None


@dataclass(frozen=True)
class PolicySpec:
    """Parsed and validated maynot.toml policy specification."""

    rules: tuple[RuleSpec, ...]
    agents: tuple[AgentName, ...] | None
    source_path: Path


@dataclass(frozen=True)
class EvalOptions:
    """Runtime options passed to agent evaluators."""

    codex_bin: str | None = None
    use_native_codex: bool = True
    gemini_policy_dir: Path | None = None


@dataclass(frozen=True)
class TargetCheckResult:
    """Per-target check outcome across all evaluated agents."""

    kind: ActionKind
    target: str
    expect: Expectation
    verdicts: tuple[AgentVerdict, ...]
    passed: bool


@dataclass(frozen=True)
class RuleCheckResult:
    """Aggregated outcome for one [[rule]] block."""

    rule_name: str
    targets: tuple[TargetCheckResult, ...]
    passed: bool


@dataclass(frozen=True)
class CheckReport:
    """Complete output of `maynot check`."""

    repo: Path
    config_path: Path
    agents: tuple[AgentName, ...]
    results: tuple[RuleCheckResult, ...]
    passed: bool
    total_checks: int
    failed_checks: int
    unknown_checks: int
    scope_disclaimer: str = SCOPE_DISCLAIMER


@dataclass(frozen=True)
class ExplainReport:
    """Complete output of `maynot explain`."""

    repo: Path
    kind: ActionKind
    target: str
    verdicts: tuple[AgentVerdict, ...]
    scope_disclaimer: str = SCOPE_DISCLAIMER
