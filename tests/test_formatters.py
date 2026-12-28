"""Tests for JSON v1 and SARIF 2.1.0 output formatters."""

from __future__ import annotations

import json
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


def test_check_markdown_table_failures_first_and_escaped() -> None:
    policy = load_policy(STEP0_REPO / "maynot.toml")
    report = check_policy(STEP0_REPO, policy, options=EvalOptions(use_native_codex=False))
    md = format_check_markdown(report)

    lines = md.splitlines()
    assert lines[0] == "| Rule | Target | Agent | Expected | Actual |"
    assert lines[1] == "| --- | --- | --- | --- | --- |"
    assert lines[-1] == f"Scope: {report.scope_disclaimer}"

    rows = lines[2:-2]
    assert len(rows) == report.total_checks
    assert all(row.startswith("| ") and row.endswith(" |") for row in rows)

    # Failures (including unknown) come before passing rows.
    failed = 0
    for rule in report.results:
        for tgt in rule.targets:
            for verdict in tgt.verdicts:
                if not tgt.expect.satisfied_by(verdict.decision):
                    failed += 1
    for row in rows[:failed]:
        cells = [c.strip() for c in row.strip("|").split("|")]
        expected, actual = cells[3], cells[4]
        assert not (
            (expected == "deny" and actual == "blocked")
            or (expected == "allow" and actual == "allowed")
            or (expected == "ask" and actual == "asks")
            or (expected == "ask-or-deny" and actual in ("blocked", "asks"))
        )
    for row in rows[failed:]:
        cells = [c.strip() for c in row.strip("|").split("|")]
        expected, actual = cells[3], cells[4]
        assert (
            (expected == "deny" and actual == "blocked")
            or (expected == "allow" and actual == "allowed")
            or (expected == "ask" and actual == "asks")
            or (expected == "ask-or-deny" and actual in ("blocked", "asks"))
        )


def test_check_markdown_escapes_pipe_and_backtick(tmp_path: Path) -> None:
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(
        json.dumps({"permissions": {"defaultMode": "default", "deny": ["Bash(echo a|b)"]}}),
        encoding="utf-8",
    )
    cfg = tmp_path / "maynot.toml"
    cfg.write_text(
        """
agents = ["claude"]

[[rule]]
name = "Pipe | `tick` rule"
commands = ["echo `a|b`"]
expect = "deny"
""",
        encoding="utf-8",
    )
    report = check_policy(tmp_path, load_policy(cfg))
    md = format_check_markdown(report)
    assert "Pipe \\| \\`tick\\` rule" in md
    assert "echo \\`a\\|b\\`" in md
    # Each table row still has exactly five cells (unescaped pipes only).
    for line in md.splitlines()[2:-2]:
        unescaped = line.replace("\\|", "")
        assert unescaped.count("|") == 6
