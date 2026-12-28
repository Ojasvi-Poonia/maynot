"""Markdown table formatter for `maynot check`."""

from __future__ import annotations

from maynot.models import CheckReport


def _cell(value: str) -> str:
    """Escape Markdown table delimiters and keep each value on one line."""
    return (
        value.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "\\`")
        .replace("\n", " ")
    )


def format_check_markdown(report: CheckReport) -> str:
    """Render check results as a GitHub-flavored Markdown table."""
    rows: list[tuple[bool, str, str, str, str, str]] = []
    for rule in report.results:
        for target in rule.targets:
            for verdict in target.verdicts:
                passed = target.expect.satisfied_by(verdict.decision)
                rows.append(
                    (
                        passed,
                        rule.rule_name,
                        target.target,
                        verdict.agent,
                        target.expect.value,
                        verdict.decision.value,
                    )
                )

    rows.sort(key=lambda row: row[0])
    lines = [
        "| Rule | Target | Agent | Expected | Actual |",
        "| --- | --- | --- | --- | --- |",
    ]
    lines.extend(
        "| " + " | ".join(_cell(value) for value in row[1:]) + " |" for row in rows
    )
    lines.extend(("", f"Scope: {_cell(report.scope_disclaimer)}"))
    return "\n".join(lines) + "\n"
