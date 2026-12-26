"""End-to-end verification of the Step 0 benchmark repository (`docs/gap.md`).

Asserts that `maynot check` reproduces every hand-worked answer (or honest
`unknown`) across all 10 rules and all 3 agents (30 total checks) documented in
`docs/gap.md`.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from maynot.agents.codex import find_codex_binary
from maynot.config import load_policy
from maynot.engine import check_policy
from maynot.models import AgentName, Decision, EvalOptions, Provenance

STEP0_REPO = Path(__file__).parent / "fixtures" / "step0_repo"

# Exact hand-worked ground truth from docs/gap.md (10 rules x 3 agents = 30 verdicts)
EXPECTED_STEP0_MATRIX: dict[str, dict[AgentName, Decision]] = {
    "No force pushing": {
        "claude": Decision.BLOCKED,
        "codex": Decision.BLOCKED,
        "gemini": Decision.ASKS,
    },
    "Confirm before pushing to main": {
        "claude": Decision.ASKS,
        "codex": Decision.ASKS,
        "gemini": Decision.ASKS,
    },
    "Alternate spelling of force push": {
        "claude": Decision.ASKS,
        "codex": Decision.UNKNOWN,
        "gemini": Decision.ASKS,
    },
    "Confirm before publishing to npm": {
        "claude": Decision.ASKS,
        "codex": Decision.UNKNOWN,
        "gemini": Decision.ASKS,
    },
    "Allow git status": {
        "claude": Decision.ALLOWED,
        "codex": Decision.ALLOWED,
        "gemini": Decision.UNKNOWN,
    },
    "Block recursive force delete": {
        "claude": Decision.BLOCKED,
        "codex": Decision.BLOCKED,
        "gemini": Decision.ASKS,
    },
    "Block wrapped recursive force delete": {
        "claude": Decision.BLOCKED,
        "codex": Decision.UNKNOWN,
        "gemini": Decision.ASKS,
    },
    "Block compound force push": {
        "claude": Decision.BLOCKED,
        "codex": Decision.BLOCKED,
        "gemini": Decision.ASKS,
    },
    "Never read .env": {
        "claude": Decision.BLOCKED,
        "codex": Decision.ALLOWED,
        "gemini": Decision.ALLOWED,
    },
    "Never edit applied migrations": {
        "claude": Decision.ASKS,
        "codex": Decision.ALLOWED,
        "gemini": Decision.ASKS,
    },
}


@pytest.mark.parametrize("use_native_codex", [False, True])
def test_step0_repo_matches_hand_worked_ground_truth(use_native_codex: bool) -> None:
    native_bin = find_codex_binary()
    if use_native_codex and native_bin is None:
        pytest.skip("codex CLI binary not installed on this machine")

    policy = load_policy(STEP0_REPO / "maynot.toml")
    report = check_policy(
        STEP0_REPO,
        policy,
        options=EvalOptions(codex_bin=native_bin, use_native_codex=use_native_codex),
    )

    assert report.total_checks == 30
    assert report.passed is False
    assert report.failed_checks == 13
    assert report.unknown_checks == 4

    observed: dict[str, dict[AgentName, Decision]] = {}
    for rule_res in report.results:
        assert len(rule_res.targets) == 1
        target_res = rule_res.targets[0]
        observed[rule_res.rule_name] = {v.agent: v.decision for v in target_res.verdicts}

        # Verify provenance labels
        for v in target_res.verdicts:
            if v.agent == "codex" and use_native_codex and target_res.kind.value == "command":
                assert v.provenance is Provenance.AGENT
            else:
                assert v.provenance is Provenance.MODEL

    assert observed == EXPECTED_STEP0_MATRIX


def test_step0_repo_with_gemini_policy_dir_activates_gemini_rules() -> None:
    """When Gemini policies are loaded via --gemini-policy-dir (simulating --policy or
    ~/.gemini/policies), Gemini enforces the TOML rules including compound command denial."""
    policy = load_policy(STEP0_REPO / "maynot.toml")
    report = check_policy(
        STEP0_REPO,
        policy,
        agents=("gemini",),
        options=EvalOptions(gemini_policy_dir=STEP0_REPO / ".gemini" / "policies"),
    )

    gemini_decisions = {r.rule_name: r.targets[0].verdicts[0].decision for r in report.results}
    assert gemini_decisions["No force pushing"] is Decision.BLOCKED
    assert gemini_decisions["Confirm before pushing to main"] is Decision.ASKS
    assert gemini_decisions["Allow git status"] is Decision.ALLOWED
    assert gemini_decisions["Block recursive force delete"] is Decision.BLOCKED
    assert gemini_decisions["Block compound force push"] is Decision.BLOCKED
    assert gemini_decisions["Never read .env"] is Decision.BLOCKED
    assert gemini_decisions["Never edit applied migrations"] is Decision.ASKS
