# AGENTS.md — Contributor & Code-Review Guide for AI Coding Agents

This repository builds **`maynot`**, a static, read-only, zero-runtime-dependency Python CLI that checks whether AI coding agent permission rules actually hold across Claude Code, OpenAI Codex, and Gemini CLI.

## Hard invariants

- **Zero runtime dependencies:** `pyproject.toml` `dependencies = []` (Python 3.11+ standard library only).
- **Never execute untrusted inputs:** tested commands, hooks, MCP servers, `apiKeyHelper`, external safety checkers, and Starlark `.rules` expressions must never be executed (`ast.parse()` only; `subprocess.run(..., shell=False)` only for `codex execpolicy check`).
- **Honesty over false confidence:** never report `blocked` when hooks, unpinned modes, external user/managed settings, or disabled tiers could undo the block; report `unknown` instead.
- **Primary sources required:** every modelled behavior in `src/maynot/agents/` must map to official documentation or upstream source with version + review date and a linked conformance test.

## Local verification commands

```bash
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy
uv run pytest
uv run maynot check
```

## Codex CLI code review workflow

Run read-only Codex reviews directly from the terminal before opening or merging pull requests:

```bash
# Review uncommitted changes
codex review --uncommitted

# Review a branch against main
codex review --base main

# Run a targeted read-only security/correctness audit
codex exec -s read-only --ephemeral "Review src/maynot/ for false 'blocked' verdicts, parser/ReDoS issues, and SARIF 2.1.0 compliance."
```

When reviewing changes in this repository, prioritize:
1. False `blocked` or false `allowed` verdicts compared against official Claude Code, Codex, and Gemini CLI documentation.
2. Safe handling of untrusted repo config files (size bounds, regex backtracking, AST complexity, URI encoding).
3. Strict mypy typing, ruff compliance, and parity between `src/maynot/agents/codex.py` and live `codex execpolicy check`.
