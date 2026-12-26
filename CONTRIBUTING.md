# Contributing to `maynot`

Thank you for your interest in contributing to `maynot`.

## Development setup

Requires Python 3.11+ and [`uv`](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/Ojasvi-Poonia/maynot.git
cd maynot
uv sync
```

Run the full verification suite before opening a pull request:

```bash
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy
uv run pytest
```

If you have the OpenAI `codex` CLI installed locally, `pytest` also runs the live parity tests in `tests/test_codex_parity.py` (marked `@pytest.mark.codex_native`) comparing `maynot`'s Python Starlark model against `codex execpolicy check`.

## Rules for permission-model changes

Because `maynot` exists to prevent false confidence in security guardrails, every change to an agent evaluator must follow these principles:

1. **Link to primary documentation or upstream source.** Every new modelled behavior must include at least one test case with the official documentation URL (or upstream commit/source link), agent version, and review date.
2. **Write the test first.** Reproduce the documented behavior or bug in a failing test before changing evaluator logic.
3. **Prefer `unknown` over guessing.** Never return `blocked` when hooks, unmodeled modes, user/managed settings, or disabled tiers could undo the block.
4. **Never execute untrusted input.** Never run tested commands, hooks, MCP servers, or `eval()`/`exec()` on repository files.
5. **Keep runtime dependencies at zero** unless a clear, compelling reason is discussed and agreed on first.

## Pull requests

Keep pull requests small, focused, and passing all checks (`ruff`, `mypy`, `pytest`).
