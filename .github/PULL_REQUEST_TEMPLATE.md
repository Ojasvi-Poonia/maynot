## Summary

<!-- Briefly describe what this PR changes and why. -->

## Primary sources (required for `src/maynot/agents/` changes)

<!-- Link official documentation or upstream source, plus agent version and review date. -->
- Source URL:
- Agent version & docs date:

## Verification

- [ ] `uv run ruff check src tests`
- [ ] `uv run ruff format --check src tests`
- [ ] `uv run mypy`
- [ ] `uv run pytest`
- [ ] `uv run maynot check`

## Hard invariants checklist

- [ ] Zero runtime dependencies preserved (`pyproject.toml` `dependencies = []`).
- [ ] Never executes untrusted repo input (commands, hooks, MCP servers, `eval`/`exec`).
- [ ] Reports `unknown` rather than guessing `blocked` when external settings, hooks, or unpinned modes could override a rule.
- [ ] Added or updated doc-linked regression tests (and Codex CLI parity tests where applicable).
