"""Parity tests comparing maynot's Python Codex model against live `codex execpolicy check`.

When the `codex` CLI binary is installed on the host, every command case in
`tests/test_codex.py` that uses `.codex/rules/*.rules` is evaluated by BOTH:
1. Live `codex execpolicy check` (`Provenance.AGENT`, "from the agent")
2. `maynot`'s pure-Python Starlark model (`Provenance.MODEL`, "from our model")

and asserted to return identical decisions and matched prefixes.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from maynot.agents.codex import (
    CodexEvaluator,
    evaluate_rules_model,
    evaluate_rules_native,
    find_codex_binary,
    parse_codex_rules_files,
)
from maynot.models import ActionKind, EvalOptions, Provenance
from tests.test_codex import CODEX_CASES, CodexDocCase

_NATIVE_CODEX = find_codex_binary()

_COMMAND_CASES_WITH_RULES = tuple(
    c for c in CODEX_CASES if c.kind is ActionKind.COMMAND and c.rules_files
)


@pytest.mark.codex_native
@pytest.mark.skipif(_NATIVE_CODEX is None, reason="codex CLI binary not installed on this machine")
@pytest.mark.parametrize(
    "case",
    _COMMAND_CASES_WITH_RULES,
    ids=[c.case_id for c in _COMMAND_CASES_WITH_RULES],
)
def test_codex_model_matches_live_codex_execpolicy_check(
    tmp_path: Path, case: CodexDocCase
) -> None:
    codex_dir = tmp_path / ".codex"
    rules_dir = codex_dir / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    for fname, content in case.rules_files.items():
        (rules_dir / fname).write_text(content, encoding="utf-8")
    if case.config_toml is not None:
        (codex_dir / "config.toml").write_text(case.config_toml, encoding="utf-8")
    if case.hooks_json is not None:
        (codex_dir / "hooks.json").write_text(case.hooks_json, encoding="utf-8")

    evaluator = CodexEvaluator()
    native_verdict = evaluator.evaluate(
        tmp_path,
        case.kind,
        case.target,
        EvalOptions(codex_bin=_NATIVE_CODEX, use_native_codex=True),
    )
    model_verdict = evaluator.evaluate(
        tmp_path,
        case.kind,
        case.target,
        EvalOptions(use_native_codex=False),
    )

    assert native_verdict.decision is model_verdict.decision, (
        f"Parity mismatch on {case.case_id}: "
        f"native={native_verdict.decision} ({native_verdict.summary}) vs "
        f"model={model_verdict.decision} ({model_verdict.summary})"
    )
    assert native_verdict.decision is case.expected
    if case.config_toml is None or "unclosed" not in case.config_toml:
        assert native_verdict.provenance is Provenance.AGENT
    assert model_verdict.provenance is Provenance.MODEL


@pytest.mark.codex_native
@pytest.mark.skipif(_NATIVE_CODEX is None, reason="codex CLI binary not installed on this machine")
@pytest.mark.parametrize(
    "argv",
    [
        ["git", "push", "--force", "origin", "main"],
        ["git", "push", "origin", "main"],
        ["git", "push-all", "origin", "main"],
        ["/usr/bin/git", "push", "origin", "main"],
        ["/tmp/evil/git", "push", "origin", "main"],
        ["BASH", "RUN", "x.sh"],
        ["echo", "hi"],
        ["npm", "publish"],
    ],
)
def test_direct_rules_api_prefix_and_resolved_program_parity(
    tmp_path: Path, argv: list[str]
) -> None:
    assert _NATIVE_CODEX is not None
    rules_file = tmp_path / "parity.rules"
    rules_file.write_text(
        """\
host_executable(
    name = "git",
    paths = ["/usr/bin/git"],
)
prefix_rule(
    pattern = ["git", ["push", "push-all"], "--force"],
    decision = "forbidden",
    justification = "No force push",
)
prefix_rule(
    pattern = ["git", ["push", "push-all"]],
    decision = "prompt",
)
prefix_rule(
    pattern = ["bash", "run"],
    decision = "forbidden",
    canonical_matching = True,
)
prefix_rule(pattern = ["echo"])
""",
        encoding="utf-8",
    )

    files = [(rules_file, "parity.rules")]
    parsed_rules, host_execs = parse_codex_rules_files(files)
    native = evaluate_rules_native(_NATIVE_CODEX, files, argv, resolve_host_executables=True)
    model = evaluate_rules_model(parsed_rules, host_execs, argv, resolve_host_executables=True)

    assert native.error is None
    assert native.decision == model.decision
    assert sorted((m.matched_prefix, m.decision, m.resolved_program) for m in native.matches) == (
        sorted((m.matched_prefix, m.decision, m.resolved_program) for m in model.matches)
    )
