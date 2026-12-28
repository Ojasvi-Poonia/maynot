"""Command-line interface for maynot."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import cast

from maynot import __version__
from maynot.config import ConfigError, load_policy
from maynot.engine import check_policy, explain_action
from maynot.formatters import (
    format_check_json,
    format_check_markdown,
    format_check_sarif,
    format_check_text,
    format_explain_json,
    format_explain_text,
)
from maynot.models import ALL_AGENTS, ActionKind, AgentName, EvalOptions


def _add_common_eval_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path("."),
        help="Path to the repository root to inspect (default: current directory).",
    )
    parser.add_argument(
        "--agent",
        action="append",
        choices=list(ALL_AGENTS),
        dest="agents",
        help="Restrict evaluation to one or more agents (repeatable).",
    )
    parser.add_argument(
        "--codex-bin",
        type=str,
        default=None,
        help="Explicit path to the `codex` binary for `codex execpolicy check`.",
    )
    parser.add_argument(
        "--no-native-codex",
        action="store_true",
        help="Do not invoke the local `codex` binary; use maynot's Python model instead.",
    )
    parser.add_argument(
        "--gemini-policy-dir",
        type=Path,
        default=None,
        help=(
            "Additional Gemini CLI policy directory "
            "(simulating `--policy` or `~/.gemini/policies`)."
        ),
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="maynot",
        description=(
            "Verify that what your AI coding agents may not do is really blocked "
            "across Claude Code, Codex, and Gemini CLI."
        ),
    )
    parser.add_argument("--version", action="version", version=f"maynot {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    check_p = subparsers.add_parser(
        "check",
        help="Check all rules in maynot.toml against the repository's agent settings.",
    )
    _add_common_eval_args(check_p)
    check_p.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to maynot.toml (default: <repo>/maynot.toml).",
    )
    check_p.add_argument(
        "--format",
        choices=["text", "json", "sarif", "markdown"],
        default="text",
        help="Output format (default: text).",
    )

    explain_p = subparsers.add_parser(
        "explain",
        help="Explain how each agent handles a single shell command or file path.",
    )
    explain_p.add_argument(
        "target",
        help="Shell command (default) or file path (with --kind read|write) to inspect.",
    )
    explain_p.add_argument(
        "--kind",
        choices=[k.value for k in ActionKind],
        default=ActionKind.COMMAND.value,
        help="Action kind to evaluate (default: command).",
    )
    _add_common_eval_args(explain_p)
    explain_p.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text).",
    )

    return parser


def _parse_agents_arg(raw: list[str] | None) -> tuple[AgentName, ...] | None:
    if not raw:
        return None
    seen: list[AgentName] = []
    for item in raw:
        agent = cast(AgentName, item)
        if agent not in seen:
            seen.append(agent)
    return tuple(seen)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the maynot CLI and return an integer exit code."""
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    repo: Path = args.repo.resolve()
    if not repo.exists() or not repo.is_dir():
        print(f"maynot: repository directory not found: {repo}", file=sys.stderr)
        return 2

    options = EvalOptions(
        codex_bin=args.codex_bin,
        use_native_codex=not args.no_native_codex,
        gemini_policy_dir=args.gemini_policy_dir.resolve() if args.gemini_policy_dir else None,
    )
    agents = _parse_agents_arg(args.agents)

    if args.command == "check":
        config_path: Path = (
            args.config.resolve() if args.config is not None else (repo / "maynot.toml")
        )
        try:
            policy = load_policy(config_path)
        except ConfigError as exc:
            print(f"maynot: {exc}", file=sys.stderr)
            return 2

        report = check_policy(repo, policy, agents=agents, options=options)
        if args.format == "text":
            sys.stdout.write(format_check_text(report))
        elif args.format == "json":
            sys.stdout.write(format_check_json(report))
        elif args.format == "sarif":
            sys.stdout.write(format_check_sarif(report))
        elif args.format == "markdown":
            sys.stdout.write(format_check_markdown(report))
        return 0 if report.passed else 1

    if args.command == "explain":
        kind = ActionKind(args.kind)
        if not args.target.strip():
            print("maynot: target must be non-empty", file=sys.stderr)
            return 2
        explain_rep = explain_action(repo, kind, args.target, agents=agents, options=options)
        if args.format == "text":
            sys.stdout.write(format_explain_text(explain_rep))
        elif args.format == "json":
            sys.stdout.write(format_explain_json(explain_rep))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
