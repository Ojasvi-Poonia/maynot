"""Agent evaluator registry and base protocol."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from maynot.models import (
    ALL_AGENTS,
    ActionKind,
    AgentName,
    AgentVerdict,
    Decision,
    EvalOptions,
    ModelMetadata,
    Provenance,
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


class _UnimplementedEvaluator:
    """Honest fallback evaluator used before an agent backend is registered."""

    def __init__(self, name: AgentName) -> None:
        self.name: AgentName = name
        self.metadata = ModelMetadata(
            agent=name,
            agent_version="unimplemented",
            docs_date="2026-12-26",
            docs_urls=(),
            engine_description="Evaluator not yet implemented",
        )

    def detect(self, repo: Path) -> bool:
        return False

    def evaluate(
        self,
        repo: Path,
        kind: ActionKind,
        target: str,
        options: EvalOptions,
    ) -> AgentVerdict:
        return AgentVerdict(
            agent=self.name,
            decision=Decision.UNKNOWN,
            provenance=Provenance.MODEL,
            summary=f"No evaluator registered yet for '{self.name}'.",
            metadata=self.metadata,
        )


def default_evaluators() -> dict[AgentName, AgentEvaluator]:
    """Return the built-in evaluator mapping for all supported agents."""
    from maynot.agents.claude import ClaudeEvaluator
    from maynot.agents.codex import CodexEvaluator

    evaluators: dict[AgentName, AgentEvaluator] = {
        agent: _UnimplementedEvaluator(agent) for agent in ALL_AGENTS
    }
    evaluators["claude"] = ClaudeEvaluator()
    evaluators["codex"] = CodexEvaluator()
    return evaluators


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
