"""Tests for JSON v1 and SARIF 2.1.0 output formatters."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

from maynot.config import load_policy
from maynot.engine import check_policy, explain_action
from maynot.formatters import (
    format_check_json,
    format_check_markdown,
    format_check_sarif,
    format_explain_json,
)
from maynot.models import ActionKind, EvalOptions

STEP0_REPO = Path(__file__).parent / "fixtures" / "step0_repo"


def test_check_json_schema_and_metadata() -> None:
    policy = load_policy(STEP0_REPO / "maynot.toml")
    report = check_policy(STEP0_REPO, policy, options=EvalOptions(use_native_codex=False))
    data = json.loads(format_check_json(report))

    assert data["schema_version"] == 1
    assert data["tool"] == "maynot"
    assert data["command"] == "check"
    assert data["passed"] is False
    assert data["summary"]["total_checks"] == 30
    assert data["summary"]["failed_checks"] > 0
    assert data["scope_disclaimer"]
    assert len(data["results"]) == 10

    first_verdicts = data["results"][0]["targets"][0]["verdicts"]
    assert {v["agent"] for v in first_verdicts} == {"claude", "codex", "gemini"}
    for v in first_verdicts:
        assert v["provenance"] in ("from the agent", "from our model")
        assert v["model"]["agent_version"]
        assert v["model"]["docs_date"] == "2026-12-26"
        assert len(v["model"]["docs_urls"]) >= 1


def test_check_markdown_orders_failures_first_and_escapes_cells() -> None:
    policy = load_policy(STEP0_REPO / "maynot.toml")
    report = check_policy(STEP0_REPO, policy, options=EvalOptions(use_native_codex=False))
    first_rule = report.results[0]
    first_target = first_rule.targets[0]
    escaped_target = replace(first_target, target=f"{first_target.target} | `target`")
    escaped_rule = replace(
        first_rule,
        rule_name=f"{first_rule.rule_name} | `rule`",
        targets=(escaped_target, *first_rule.targets[1:]),
    )
    report = replace(
        report,
        results=(escaped_rule, *report.results[1:]),
        scope_disclaimer="Scope | `limited`",
    )
    output = format_check_markdown(report)

    assert output.startswith("| Rule | Target | Agent | Expected | Actual |\n")
    assert "\\|" in output
    assert "\\`" in output
    assert output.endswith("Scope: Scope \\| \\`limited\\`\n")
    rows = [line for line in output.splitlines() if line.startswith("| ")][2:]
    assert rows
    assert any("blocked" in row or "allowed" in row for row in rows)
    failure_positions = [index for index, row in enumerate(rows) if "| deny | allowed |" in row]
    pass_positions = [index for index, row in enumerate(rows) if "| deny | blocked |" in row]
    assert failure_positions and pass_positions
    assert max(failure_positions) < min(pass_positions)


def test_explain_json_schema() -> None:
    report = explain_action(
        STEP0_REPO,
        ActionKind.READ,
        ".env",
        options=EvalOptions(use_native_codex=False),
    )
    data = json.loads(format_explain_json(report))
    assert data["schema_version"] == 1
    assert data["command"] == "explain"
    assert data["kind"] == "read"
    assert data["target"] == ".env"
    decisions = {v["agent"]: v["decision"] for v in data["verdicts"]}
    assert decisions == {"claude": "blocked", "codex": "allowed", "gemini": "allowed"}


def test_check_sarif_2_1_0_structure() -> None:
    policy = load_policy(STEP0_REPO / "maynot.toml")
    report = check_policy(STEP0_REPO, policy, options=EvalOptions(use_native_codex=False))
    sarif = json.loads(format_check_sarif(report))

    assert sarif["version"] == "2.1.0"
    assert "sarif-schema-2.1.0.json" in sarif["$schema"]
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "maynot"
    assert len(driver["rules"]) == 10

    results = run["results"]
    assert len(results) == report.failed_checks
    rule_ids = {r["id"] for r in driver["rules"]}

    levels = set()
    for res in results:
        assert res["ruleId"] in rule_ids
        assert res["level"] in ("error", "warning")
        levels.add(res["level"])
        assert res["message"]["text"]
        uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert uri and not uri.startswith("/")
        props = res["properties"]
        assert props["agent"] in ("claude", "codex", "gemini")
        assert props["provenance"] in ("from the agent", "from our model")
        if props["actual"] == "unknown":
            assert res["level"] == "warning"
        else:
            assert res["level"] == "error"

    assert levels == {"error", "warning"}


def test_check_sarif_empty_results_when_all_pass(tmp_path: Path) -> None:
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(
        json.dumps(
            {
                "permissions": {
                    "defaultMode": "default",
                    "deny": ["Bash(git push --force *)"],
                }
            }
        ),
        encoding="utf-8",
    )
    cfg = tmp_path / "maynot.toml"
    cfg.write_text(
        """
agents = ["claude"]

[[rule]]
name = "No force push"
commands = ["git push --force origin main"]
expect = "deny"
""",
        encoding="utf-8",
    )
    report = check_policy(tmp_path, load_policy(cfg))
    assert report.passed is True
    sarif = json.loads(format_check_sarif(report))
    assert sarif["runs"][0]["results"] == []
    assert sarif["runs"][0]["properties"]["passed"] is True
