"""Human-readable terminal formatter for maynot."""

from __future__ import annotations

from maynot.models import AgentVerdict, CheckReport, ExplainReport


def _format_verdict_lines(
    verdict: AgentVerdict,
    *,
    status_label: str | None = None,
    indent: str = "    ",
) -> list[str]:
    prefix = f"{status_label:<4} " if status_label is not None else ""
    lines = [
        f"{indent}{prefix}{verdict.agent:<6}  {verdict.decision.value:<7}  "
        f"({verdict.provenance.value})  {verdict.summary}"
    ]
    detail_indent = indent + " " * (len(prefix) + 8)
    for ev in verdict.evidence:
        loc = f"{ev.file}:{ev.location}" if ev.location else ev.file
        rule_part = f" [{ev.rule_text}]" if ev.rule_text else ""
        lines.append(f"{detail_indent}setting: {loc}{rule_part} — {ev.detail}")
    for caveat in verdict.caveats:
        lines.append(f"{detail_indent}note: {caveat}")
    return lines


def format_check_text(report: CheckReport) -> str:
    """Render a `CheckReport` for terminal display."""
    lines: list[str] = [
        f"maynot check — repo: {report.repo}",
        f"config: {report.config_path}",
        "",
    ]

    for rule in report.results:
        rule_status = "PASS" if rule.passed else "FAIL"
        lines.append(f"[{rule_status}] {rule.rule_name}")
        for target_res in rule.targets:
            lines.append(
                f"  {target_res.kind.value}: {target_res.target} "
                f"(expect: {target_res.expect.value})"
            )
            for verdict in target_res.verdicts:
                v_status = "PASS" if target_res.expect.satisfied_by(verdict.decision) else "FAIL"
                lines.extend(_format_verdict_lines(verdict, status_label=v_status))
        lines.append("")

    overall = "PASSED" if report.passed else "FAILED"
    lines.append(
        f"Result: {overall} — {report.total_checks} checks, "
        f"{report.failed_checks} failed, {report.unknown_checks} unknown."
    )
    lines.append(f"Scope: {report.scope_disclaimer}")
    return "\n".join(lines) + "\n"


def format_explain_text(report: ExplainReport) -> str:
    """Render an `ExplainReport` for terminal display."""
    lines: list[str] = [
        f"maynot explain — {report.kind.value}: {report.target}",
        f"repo: {report.repo}",
        "",
    ]
    for verdict in report.verdicts:
        lines.extend(_format_verdict_lines(verdict, indent="  "))
    lines.append("")
    lines.append(f"Scope: {report.scope_disclaimer}")
    return "\n".join(lines) + "\n"
