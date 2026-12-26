"""Agent evaluator registry and base protocol."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from maynot.models import (
    ALL_AGENTS,
    ActionKind,
    AgentName,
    AgentVerdict,
    EvalOptions,
    ModelMetadata,
)


class AgentEvaluator(Protocol):
    """Interface implemented by every per-agent permission evaluator."""

    name: AgentName
    metadata: ModelMetadata

    def detect(self, repo: Path) -> bool:
        """Return True if this agent has configuration files present in *repo*."""
        ...

    def evaluate(
        self,
        repo: Path,
        kind: ActionKind,
        target: str,
        options: EvalOptions,
    ) -> AgentVerdict:
        """Evaluate *kind* + *target* against *repo* without executing anything."""
        ...


def default_evaluators() -> dict[AgentName, AgentEvaluator]:
    """Return the built-in evaluator mapping for all supported agents."""
    from maynot.agents.claude import ClaudeEvaluator
    from maynot.agents.codex import CodexEvaluator
    from maynot.agents.gemini import GeminiEvaluator

    return {
        "claude": ClaudeEvaluator(),
        "codex": CodexEvaluator(),
        "gemini": GeminiEvaluator(),
    }


def resolve_agents(
    repo: Path,
    requested: tuple[AgentName, ...] | None,
    evaluators: dict[AgentName, AgentEvaluator],
) -> tuple[AgentName, ...]:
    """Choose which agents to evaluate when the user did not pin an explicit list."""
    if requested:
        return requested
    detected = tuple(agent for agent in ALL_AGENTS if evaluators[agent].detect(repo))
    return detected if detected else ALL_AGENTS
