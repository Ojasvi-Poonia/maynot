"""Policy checking and single-action explanation orchestration."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from maynot.agents.base import AgentEvaluator, default_evaluators, resolve_agents
from maynot.models import (
    ActionKind,
    AgentName,
    CheckReport,
    Decision,
    EvalOptions,
    ExplainReport,
    PolicySpec,
    RuleCheckResult,
    TargetCheckResult,
)


def _merge_evaluators(
    evaluators: Mapping[AgentName, AgentEvaluator] | None,
) -> dict[AgentName, AgentEvaluator]:
    merged = default_evaluators()
    if evaluators is not None:
        merged.update(evaluators)
    return merged


def check_policy(
    repo: Path,
    policy: PolicySpec,
    *,
    agents: tuple[AgentName, ...] | None = None,
    options: EvalOptions | None = None,
    evaluators: Mapping[AgentName, AgentEvaluator] | None = None,
) -> CheckReport:
    """Evaluate every rule and target in *policy* against *repo*."""
    if agents is not None and len(agents) == 0:
        raise ValueError("agents must not be empty when explicitly specified")
    opts = options or EvalOptions()
    eval_map = _merge_evaluators(evaluators)
    default_selected = resolve_agents(repo, agents or policy.agents, eval_map)

    rule_results: list[RuleCheckResult] = []
    total_checks = 0
    failed_checks = 0
    unknown_checks = 0

    for rule in policy.rules:
        active_agents = agents if agents is not None else (rule.agents or default_selected)
        target_results: list[TargetCheckResult] = []
        for kind, target in rule.targets:
            verdicts = tuple(
                eval_map[agent].evaluate(repo, kind, target, opts) for agent in active_agents
            )
            target_passed = True
            for verdict in verdicts:
                total_checks += 1
                if verdict.decision is Decision.UNKNOWN:
                    unknown_checks += 1
                if not rule.expect.satisfied_by(verdict.decision):
                    failed_checks += 1
                    target_passed = False
            target_results.append(
                TargetCheckResult(
                    kind=kind,
                    target=target,
                    expect=rule.expect,
                    verdicts=verdicts,
                    passed=target_passed,
                )
            )
        rule_results.append(
            RuleCheckResult(
                rule_name=rule.name,
                targets=tuple(target_results),
                passed=all(t.passed for t in target_results),
            )
        )

    return CheckReport(
        repo=repo,
        config_path=policy.source_path,
        agents=default_selected,
        results=tuple(rule_results),
        passed=failed_checks == 0,
        total_checks=total_checks,
        failed_checks=failed_checks,
        unknown_checks=unknown_checks,
    )


def explain_action(
    repo: Path,
    kind: ActionKind,
    target: str,
    *,
    agents: tuple[AgentName, ...] | None = None,
    options: EvalOptions | None = None,
    evaluators: Mapping[AgentName, AgentEvaluator] | None = None,
) -> ExplainReport:
    """Explain how every selected agent handles a single action in *repo*."""
    if agents is not None and len(agents) == 0:
        raise ValueError("agents must not be empty when explicitly specified")
    opts = options or EvalOptions()
    eval_map = _merge_evaluators(evaluators)
    selected = resolve_agents(repo, agents, eval_map)
    verdicts = tuple(eval_map[agent].evaluate(repo, kind, target, opts) for agent in selected)
    return ExplainReport(
        repo=repo,
        kind=kind,
        target=target,
        verdicts=verdicts,
    )
