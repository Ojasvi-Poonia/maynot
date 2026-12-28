"""GitHub-flavored Markdown formatter for `maynot check` job summaries."""

from __future__ import annotations

from maynot.models import CheckReport


def _escape_cell(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "\\`")
        .replace("\r\n", " ")
        .replace("\n", " ")
        .replace("\r", " ")
    )


def format_check_markdown(report: CheckReport) -> str:
    """Render a `CheckReport` as a Markdown table with failures first."""
    rows: list[tuple[bool, str]] = []
    for rule in report.results:
        for tgt in rule.targets:
            for verdict in tgt.verdicts:
                passed = tgt.expect.satisfied_by(verdict.decision)
                row = (
                    f"| {_escape_cell(rule.rule_name)} "
                    f"| {_escape_cell(tgt.target)} "
                    f"| {_escape_cell(verdict.agent)} "
                    f"| {_escape_cell(tgt.expect.value)} "
                    f"| {_escape_cell(verdict.decision.value)} |"
                )
                rows.append((passed, row))

    rows.sort(key=lambda item: item[0])

    lines: list[str] = [
        "| Rule | Target | Agent | Expected | Actual |",
        "| --- | --- | --- | --- | --- |",
    ]
    lines.extend(row for _, row in rows)
    lines.append("")
    lines.append(f"Scope: {report.scope_disclaimer}")
    return "\n".join(lines) + "\n"
