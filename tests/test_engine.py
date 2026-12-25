"""Tests for core evaluation engine, text formatter, and CLI skeleton."""

from __future__ import annotations

from pathlib import Path

from maynot.agents.base import AgentEvaluator
from maynot.cli import main
from maynot.config import load_policy
from maynot.engine import check_policy, explain_action
from maynot.formatters.text import format_check_text, format_explain_text
from maynot.models import (
    ActionKind,
    AgentName,
    AgentVerdict,
    Decision,
    EvalOptions,
    Evidence,
    ModelMetadata,
    Provenance,
)


class _StubEvaluator:
    def __init__(
        self,
        name: AgentName,
        decisions: dict[tuple[ActionKind, str], Decision],
        provenance: Provenance = Provenance.MODEL,
    ) -> None:
        self.name: AgentName = name
        self._decisions = decisions
        self._provenance = provenance
        self.metadata = ModelMetadata(
            agent=name,
            agent_version="test-1.0",
            docs_date="2026-12-26",
            docs_urls=("https://example.test/docs",),
            engine_description="stub evaluator",
        )

    def detect(self, repo: Path) -> bool:
        return True

    def evaluate(
        self,
        repo: Path,
        kind: ActionKind,
        target: str,
        options: EvalOptions,
    ) -> AgentVerdict:
        decision = self._decisions.get((kind, target), Decision.UNKNOWN)
        return AgentVerdict(
            agent=self.name,
            decision=decision,
            provenance=self._provenance,
            summary=f"stub decided {decision.value}",
            evidence=(
                Evidence(
                    file=f".{self.name}/settings",
                    location="rule#0",
                    rule_text=target,
                    detail="matched stub",
                ),
            ),
            caveats=("Personal user settings are not inspected.",),
            metadata=self.metadata,
        )


def test_check_policy_passes_when_all_agents_satisfy(tmp_path: Path) -> None:
    cfg = tmp_path / "maynot.toml"
    cfg.write_text(
        """
agents = ["claude", "codex"]

[[rule]]
name = "No force push"
commands = ["git push --force origin main"]
expect = "ask-or-deny"
""",
        encoding="utf-8",
    )
    policy = load_policy(cfg)
    evaluators: dict[AgentName, AgentEvaluator] = {
        "claude": _StubEvaluator(
            "claude",
            {(ActionKind.COMMAND, "git push --force origin main"): Decision.BLOCKED},
            Provenance.MODEL,
        ),
        "codex": _StubEvaluator(
            "codex",
            {(ActionKind.COMMAND, "git push --force origin main"): Decision.ASKS},
            Provenance.AGENT,
        ),
    }

    report = check_policy(tmp_path, policy, evaluators=evaluators)
    assert report.passed is True
    assert report.total_checks == 2
    assert report.failed_checks == 0
    assert report.unknown_checks == 0

    rendered = format_check_text(report)
    assert "PASS" in rendered
    assert "from our model" in rendered
    assert "from the agent" in rendered
    assert "Only the listed commands" in rendered


def test_check_policy_fails_on_unknown(tmp_path: Path) -> None:
    cfg = tmp_path / "maynot.toml"
    cfg.write_text(
        """
agents = ["claude"]

[[rule]]
name = "No force push"
commands = ["git push --force origin main"]
expect = "ask-or-deny"
""",
        encoding="utf-8",
    )
    policy = load_policy(cfg)
    evaluators: dict[AgentName, AgentEvaluator] = {
        "claude": _StubEvaluator("claude", {}, Provenance.MODEL),
    }

    report = check_policy(tmp_path, policy, evaluators=evaluators)
    assert report.passed is False
    assert report.failed_checks == 1
    assert report.unknown_checks == 1


def test_explain_action_renders_provenance_and_evidence(tmp_path: Path) -> None:
    evaluators: dict[AgentName, AgentEvaluator] = {
        "codex": _StubEvaluator(
            "codex",
            {(ActionKind.COMMAND, "git status"): Decision.ALLOWED},
            Provenance.AGENT,
        )
    }
    report = explain_action(
        tmp_path,
        ActionKind.COMMAND,
        "git status",
        agents=("codex",),
        evaluators=evaluators,
    )
    text = format_explain_text(report)
    assert "git status" in text
    assert "allowed" in text
    assert "from the agent" in text
    assert ".codex/settings" in text


def test_cli_returns_2_on_missing_config(tmp_path: Path) -> None:
    code = main(["check", "--repo", str(tmp_path)])
    assert code == 2


def test_cli_explain_runs_end_to_end(tmp_path: Path) -> None:
    code = main(["explain", "git push origin main", "--repo", str(tmp_path)])
    assert code == 0
