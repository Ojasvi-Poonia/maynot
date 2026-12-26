"""SARIF 2.1.0 formatter for `maynot check` (CI / GitHub Code Scanning)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote

from maynot import __version__
from maynot.models import AgentVerdict, CheckReport, Decision

SARIF_SCHEMA_URL = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
INFO_URI = "https://github.com/Ojasvi-Poonia/maynot"


def _slugify(name: str, index: int) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return f"maynot/{index + 1:02d}-{slug}" if slug else f"maynot/{index + 1:02d}"


def _artifact_uri_for_verdict(verdict: AgentVerdict, report: CheckReport) -> str:
    uri: str | None = None
    for ev in verdict.evidence:
        if ev.file and not ev.file.startswith("built-in"):
            # Handle comma-joined file lists from multi-file Codex rules
            first = ev.file.split(",")[0].strip()
            if first and not first.startswith("/"):
                uri = first
                break
    if uri is None:
        try:
            uri = report.config_path.resolve().relative_to(report.repo.resolve()).as_posix()
        except ValueError:
            uri = Path(report.config_path).name
    return quote(uri, safe="/:@!$&'()*+,;=-._~")


def format_check_sarif(report: CheckReport) -> str:
    """Render a `CheckReport` as SARIF 2.1.0 JSON."""
    sarif_rules: list[dict[str, Any]] = []
    sarif_results: list[dict[str, Any]] = []

    for idx, rule in enumerate(report.results):
        rule_id = _slugify(rule.rule_name, idx)
        sarif_rules.append(
            {
                "id": rule_id,
                "name": rule.rule_name,
                "shortDescription": {"text": rule.rule_name},
                "fullDescription": {
                    "text": (
                        f"Verifies agent permission enforcement for rule '{rule.rule_name}'. "
                        f"{report.scope_disclaimer}"
                    )
                },
                "helpUri": INFO_URI,
            }
        )

        for tgt in rule.targets:
            for verdict in tgt.verdicts:
                if tgt.expect.satisfied_by(verdict.decision):
                    continue

                level = "warning" if verdict.decision is Decision.UNKNOWN else "error"
                uri = _artifact_uri_for_verdict(verdict, report)

                evidence_bits = [
                    f"{ev.file}:{ev.location} [{ev.rule_text}]"
                    if ev.rule_text
                    else f"{ev.file}:{ev.location}"
                    for ev in verdict.evidence
                ]
                msg = (
                    f"[{verdict.agent}] {tgt.kind.value} '{tgt.target}': expected "
                    f"{tgt.expect.value}, got {verdict.decision.value} "
                    f"({verdict.provenance.value}). {verdict.summary}"
                )
                if evidence_bits:
                    msg += f" Setting: {'; '.join(evidence_bits)}."

                sarif_results.append(
                    {
                        "ruleId": rule_id,
                        "level": level,
                        "message": {"text": msg},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": uri},
                                }
                            }
                        ],
                        "properties": {
                            "agent": verdict.agent,
                            "actionKind": tgt.kind.value,
                            "target": tgt.target,
                            "expected": tgt.expect.value,
                            "actual": verdict.decision.value,
                            "provenance": verdict.provenance.value,
                            "caveats": list(verdict.caveats),
                            "agentVersion": (
                                verdict.metadata.agent_version if verdict.metadata else None
                            ),
                            "docsDate": verdict.metadata.docs_date if verdict.metadata else None,
                        },
                    }
                )

    sarif: dict[str, Any] = {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "maynot",
                        "version": __version__,
                        "informationUri": INFO_URI,
                        "rules": sarif_rules,
                    }
                },
                "results": sarif_results,
                "properties": {
                    "passed": report.passed,
                    "totalChecks": report.total_checks,
                    "failedChecks": report.failed_checks,
                    "unknownChecks": report.unknown_checks,
                    "scopeDisclaimer": report.scope_disclaimer,
                },
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"
