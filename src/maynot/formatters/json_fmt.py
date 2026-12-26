"""JSON v1 output formatter for maynot."""

from __future__ import annotations

import json
from typing import Any

from maynot import __version__
from maynot.models import AgentVerdict, CheckReport, ExplainReport, ModelMetadata


def _serialize_metadata(meta: ModelMetadata | None) -> dict[str, Any] | None:
    if meta is None:
        return None
    return {
        "agent": meta.agent,
        "agent_version": meta.agent_version,
        "docs_date": meta.docs_date,
        "docs_urls": list(meta.docs_urls),
        "engine_description": meta.engine_description,
    }


def _serialize_verdict(verdict: AgentVerdict, *, passed: bool | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "agent": verdict.agent,
        "decision": verdict.decision.value,
        "provenance": verdict.provenance.value,
        "summary": verdict.summary,
        "evidence": [
            {
                "file": ev.file,
                "location": ev.location,
                "rule_text": ev.rule_text,
                "detail": ev.detail,
            }
            for ev in verdict.evidence
        ],
        "caveats": list(verdict.caveats),
        "model": _serialize_metadata(verdict.metadata),
    }
    if passed is not None:
        out["passed"] = passed
    return out


def format_check_json(report: CheckReport) -> str:
    """Serialize a `CheckReport` to indented JSON (schema v1)."""
    payload: dict[str, Any] = {
        "schema_version": 1,
        "tool": "maynot",
        "version": __version__,
        "command": "check",
        "repo": str(report.repo),
        "config_path": str(report.config_path),
        "agents": list(report.agents),
        "passed": report.passed,
        "summary": {
            "total_checks": report.total_checks,
            "failed_checks": report.failed_checks,
            "unknown_checks": report.unknown_checks,
        },
        "scope_disclaimer": report.scope_disclaimer,
        "results": [
            {
                "rule": rule.rule_name,
                "passed": rule.passed,
                "targets": [
                    {
                        "kind": tgt.kind.value,
                        "target": tgt.target,
                        "expect": tgt.expect.value,
                        "passed": tgt.passed,
                        "verdicts": [
                            _serialize_verdict(v, passed=tgt.expect.satisfied_by(v.decision))
                            for v in tgt.verdicts
                        ],
                    }
                    for tgt in rule.targets
                ],
            }
            for rule in report.results
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def format_explain_json(report: ExplainReport) -> str:
    """Serialize an `ExplainReport` to indented JSON (schema v1)."""
    payload: dict[str, Any] = {
        "schema_version": 1,
        "tool": "maynot",
        "version": __version__,
        "command": "explain",
        "repo": str(report.repo),
        "kind": report.kind.value,
        "target": report.target,
        "scope_disclaimer": report.scope_disclaimer,
        "verdicts": [_serialize_verdict(v) for v in report.verdicts],
    }
    return json.dumps(payload, indent=2) + "\n"
