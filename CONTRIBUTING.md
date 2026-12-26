# Contributing to `maynot`

Thank you for your interest in contributing to `maynot`. Bug reports, documentation fixes,
new test cases and code are all welcome.

## Ways to contribute

- **Report a bug** by opening an
  [issue](https://github.com/Ojasvi-Poonia/maynot/issues/new/choose). If a verdict doesn't
  match how Claude Code, Codex or Gemini CLI actually behave, use the agent model gap
  template and include the agent version you checked.
- **Add coverage for a new agent version** or a permission rule that isn't modelled yet,
  following the rules below.
- **Improve the docs.** Small fixes like typos and unclear wording are welcome as direct
  pull requests.

For a new feature or a larger change, please open an issue first so we can agree on the
approach before you spend time on it.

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

## Opening a pull request

1. Fork the repository and create a branch from `main`.
2. Keep the pull request small and focused on one change, and link the issue it addresses.
3. Make sure all checks pass (`ruff`, `mypy`, `pytest`).
4. Fill in the pull request template, including primary sources for any change under
   `src/maynot/agents/`.

Never commit secrets, credentials or personal data, including in test fixtures. Reviews
are about the code, and questions are welcome at any point.

## Reporting a security issue

Please don't open a public issue for a vulnerability. Report it privately as described in
[SECURITY.md](SECURITY.md).

## Code of conduct

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE).
