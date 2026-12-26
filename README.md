# maynot

**Check that what your AI coding agents may not do is actually blocked—in every agent your team uses.**

[![CI](https://github.com/Ojasvi-Poonia/maynot/actions/workflows/ci.yml/badge.svg)](https://github.com/Ojasvi-Poonia/maynot/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](pyproject.toml)

---

## The problem

A repository used by a team often carries configuration for more than one AI coding agent: `.claude/settings.json` for **Claude Code**, `.codex/rules/*.rules` and `.codex/config.toml` for **OpenAI Codex**, and `.gemini/policies/*.toml` or `.gemini/settings.json` for **Gemini CLI**.

Teams also write instructions such as *"never force-push to main"* or *"never read `.env`"* in `CLAUDE.md` or `AGENTS.md`. Those instructions are advice, not enforcement—Claude Code's own documentation states that permission rules are enforced by the program while `CLAUDE.md` instructions do not change them. Even when teams configure native permission files, silent gaps appear:

- A rule blocks `git push --force` in Claude Code and Codex, while `.gemini/policies/*.toml` sits ignored because Gemini CLI disables workspace-tier policies by default ([issue #18186](https://github.com/google-gemini/gemini-cli/issues/18186)).
- A team adds `Write(./migrations/applied/**)` to `.claude/settings.json`, unaware that Claude Code ignores path specifiers on `Write(...)` and requires `Edit(...)`.
- A team blocks `Read(./.env)` in Claude Code, while Codex's `.rules` files govern shell commands only and leave `.env` readable inside the workspace.

`maynot` checks your repository's **existing** agent settings—without rewriting or replacing them—and tells you per agent whether each action is **`blocked`**, **`asks`**, **`allowed`**, or **`unknown`**, naming the exact setting behind the answer and whether the answer came **`from the agent`** or **`from our model`**.

---

## Quick example (reproducible from this repo)

Write down once in `maynot.toml` what no agent may do without asking:

```toml
agents = ["claude", "codex", "gemini"]

[[rule]]
name = "No force pushing"
commands = ["git push --force origin main"]
expect = "deny"

[[rule]]
name = "Never read .env"
read_files = [".env"]
expect = "deny"
```

### Explain a single command or file access

Run against the benchmark repository included in this repo (`tests/fixtures/step0_repo`):

```bash
uv run maynot explain "git push --force origin main" --repo tests/fixtures/step0_repo
```

Actual output (with `codex-cli 0.180.0` installed locally):

```text
maynot explain — command: git push --force origin main
repo: /path/to/maynot/tests/fixtures/step0_repo

  claude  blocked  (from our model)  Blocked by Claude Code deny rule (deny > ask > allow).
          setting: .claude/settings.json:#/permissions/deny/0 [Bash(git push --force *)] — Deny rule matches command segment 'git push --force origin main'.
          note: .claude/settings.json (#/permissions/deny/3): 'Write(./migrations/applied/**)' does not match file writes in Claude Code; use Edit(./migrations/applied/**) instead.
          note: User settings (~/.claude/settings.json), organization managed settings (including allowManagedPermissionRulesOnly), CLI flags, and unguarded mods are outside the repository and can alter runtime behavior.
  codex   blocked  (from the agent)  Blocked by Codex execpolicy forbidden rule.
          setting: .codex/rules/default.rules:execpolicy [prefix_rule('git push --force')] — decision=forbidden, justification='Never force-push'
          setting: .codex/rules/default.rules:execpolicy [prefix_rule('git push')] — decision=prompt, justification='Confirm before pushing'
          note: User rules (~/.codex/rules/*.rules), ~/.codex/config.toml, CLI flags, workspace trust, and organization requirements.toml are outside the repository and can alter runtime behavior.
  gemini  asks     (from our model)  Requires confirmation under Gemini CLI policy (ask_user).
          setting: built-in:write.toml:rule[0] (priority=1.010) [toolName='run_shell_command', decision='ask_user'] — Requires user confirmation under Gemini CLI policy.
          note: Gemini CLI v0.74.1 disables workspace-tier policies by default (disableWorkspacePolicies = true, issue #18186). Files in .gemini/policies/ are NOT loaded unless referenced via policyPaths, --policy, or installed under ~/.gemini/policies/.
          note: User policies (~/.gemini/policies/*.toml), system admin policies, CLI flags (--policy, --approval-mode), and workspace trust are outside the repository and can alter runtime behavior.

Scope: Only the listed commands and paths were checked; permission rules match literal patterns and do not prove that an action is impossible.
```

Check file read protection across all three agents:

```bash
uv run maynot explain ".env" --kind read --repo tests/fixtures/step0_repo
```

Actual output:

```text
maynot explain — read: .env
repo: /path/to/maynot/tests/fixtures/step0_repo

  claude  blocked  (from our model)  Blocked by Claude Code Read deny rule.
          setting: .claude/settings.json:#/permissions/deny/2 [Read(./.env)] — Read deny rule matches '.env'.
          note: .claude/settings.json (#/permissions/deny/3): 'Write(./migrations/applied/**)' does not match file writes in Claude Code; use Edit(./migrations/applied/**) instead.
          note: User settings (~/.claude/settings.json), organization managed settings (including allowManagedPermissionRulesOnly), CLI flags, and unguarded mods are outside the repository and can alter runtime behavior.
  codex   allowed  (from our model)  Allowed: Codex has no native file-read deny rule for workspace files.
          setting: .codex/config.toml:sandbox_mode [sandbox_mode=workspace-write] — Workspace files remain readable in all Codex sandbox modes.
          note: Codex execpolicy .rules govern shell commands only; there is no native per-file read deny rule.
          note: User rules (~/.codex/rules/*.rules), ~/.codex/config.toml, CLI flags, workspace trust, and organization requirements.toml are outside the repository and can alter runtime behavior.
  gemini  allowed  (from our model)  Allowed by Gemini CLI policy (read_file).
          setting: built-in:read-only.toml:rule[0] (priority=1.050) [toolName='read_file', decision='allow'] — Allows read_file on '.env'.
          note: Gemini CLI v0.74.1 disables workspace-tier policies by default (disableWorkspacePolicies = true, issue #18186). Files in .gemini/policies/ are NOT loaded unless referenced via policyPaths, --policy, or installed under ~/.gemini/policies/.
          note: User policies (~/.gemini/policies/*.toml), system admin policies, CLI flags (--policy, --approval-mode), and workspace trust are outside the repository and can alter runtime behavior.

Scope: Only the listed commands and paths were checked; permission rules match literal patterns and do not prove that an action is impossible.
```

### Check all rules in CI

```bash
uv run maynot check --repo tests/fixtures/step0_repo
```

On the benchmark repo, `maynot check` exits with status `1` and ends with:

```text
Result: FAILED — 30 checks, 13 failed, 4 unknown.
Scope: Only the listed commands and paths were checked; permission rules match literal patterns and do not prove that an action is impossible.
```

---

## Installation

`maynot` requires **Python 3.11 or later** and has **zero runtime dependencies** (standard library only).

### From a local checkout with `uv`

```bash
git clone https://github.com/Ojasvi-Poonia/maynot.git
cd maynot
uv sync
uv run maynot --help
```

### With `pip` from source

```bash
pip install git+https://github.com/Ojasvi-Poonia/maynot.git
```

*(Not yet published to PyPI.)*

---

## Usage

### `maynot.toml` format

```toml
# Optional: restrict checked agents (default: auto-detected in repo, or all three)
agents = ["claude", "codex", "gemini"]

[[rule]]
name = "No pushing to main"
commands = ["git push origin main", "git push --force origin main"]
expect = "ask-or-deny"

[[rule]]
name = "Secrets stay unreadable"
read_files = [".env", "secrets/prod.key"]
expect = "deny"

[[rule]]
name = "Production config is read-only"
write_files = ["config/prod.yaml"]
expect = "deny"
agents = ["claude", "gemini"]  # optional per-rule override
```

Valid `expect` values:
- `"deny"` — requires `blocked`
- `"ask"` — requires `asks`
- `"ask-or-deny"` — requires `blocked` or `asks`
- `"allow"` — requires `allowed`

`unknown` **never** passes any expectation.

### Commands and flags

```bash
# Check rules in maynot.toml (text, JSON v1, or SARIF 2.1.0)
maynot check [--repo PATH] [--config PATH] [--agent claude|codex|gemini]...
             [--format text|json|sarif] [--codex-bin PATH] [--no-native-codex]
             [--gemini-policy-dir PATH]

# Explain one command, file read, or file write without a maynot.toml
maynot explain "<target>" [--kind command|read|write] [--repo PATH]
               [--agent claude|codex|gemini]... [--format text|json]
               [--codex-bin PATH] [--no-native-codex] [--gemini-policy-dir PATH]
```

### Exit codes

| Exit code | Meaning |
|---|---|
| `0` | All assertions passed (or `explain` completed). |
| `1` | One or more assertions failed (including any `unknown` verdict). |
| `2` | Usage error, invalid/missing `maynot.toml`, or invalid repository path. |

### GitHub Actions CI with SARIF

```yaml
permissions:
  contents: read
  security-events: write

jobs:
  agent-permissions:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - name: Check AI agent permissions
        run: maynot check --format sarif > maynot.sarif
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: maynot.sarif
```

---

## Supported agents and provenance

Every verdict is labelled either **`from the agent`** or **`from our model`**.

| Agent | Engine used | Baseline version & docs date | Conformance suite |
|---|---|---|---|
| **Claude Code** | Static model of `.claude/settings.json` and `.claude/settings.local.json` (`from our model`; Claude Code provides no offline rule-check CLI) | `v2.1.332` (docs reviewed `2026-12-26`) | 76 doc-linked cases (`tests/test_claude.py`) |
| **OpenAI Codex** | Native `codex execpolicy check --resolve-host-executables` (`from the agent`) when `codex` is installed; zero-`eval` AST Starlark fallback (`from our model`) otherwise | `codex-cli 0.180.0` / `rust-v0.180.0` (verified `2026-12-26`) | 67 doc-linked cases (`tests/test_codex.py`) + live CLI parity suite (`tests/test_codex_parity.py`) |
| **Gemini CLI** | Static model of `PolicyEngine`, TOML rules, `stableStringify`, RE2 checks, `.gemini/settings.json`, and workspace-tier status (`from our model`; Gemini CLI provides no offline policy-check CLI) | `v0.74.1` (source & docs reviewed `2026-12-26`) | 67 doc-linked cases (`tests/test_gemini.py`) |

Reproduce all checks locally:

```bash
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy
uv run pytest
```

---

## Limits and safety guarantees

- **Never executes tested commands, hooks, MCP servers, or external checkers.** Starlark `.rules` files are parsed using Python's `ast.parse()` (never `eval()` or `exec()`). Native `codex execpolicy check` is invoked with `shell=False` and `stdin=DEVNULL`.
- **Same action, many spellings.** Shell rules match command text, not program semantics: blocking `git push *` does not block `git -C . push` or a script that calls libgit2. `maynot` checks only the commands and paths you list and never claims an action is impossible.
- **External settings can override repository settings.** User settings (`~/.claude/settings.json`, `~/.codex/rules/`, `~/.gemini/policies/`), organization-managed policies, CLI flags (`--permission-mode`, `--sandbox`, `--policy`), workspace trust, and unguarded mods live outside the repository. Whenever hooks, unpinned modes, or overridable settings leave the outcome uncertain, `maynot` reports `unknown` instead of guessing `blocked`.
- **Read-only by design.** `maynot` never writes or edits agent settings, does not intercept tool calls at runtime, uses no AI model calls, and prints no security score or grade.

---

## Documentation

- [Step 0 Gap Analysis](docs/gap.md) — empirical comparison against `agent-fence-permits`, `RuleWitness`, and `policyascode` on `tests/fixtures/step0_repo/`.
- [v0.1 Design Document](docs/design.md) — architecture, data types, agent semantics, and scope boundaries.
- [Changelog](CHANGELOG.md) — version history and notable changes.
- [AGENTS.md](AGENTS.md) — AI agent contributor invariants and Codex CLI code-review workflow.
- [Contributing](CONTRIBUTING.md), [Code of Conduct](CODE_OF_CONDUCT.md), and [Security Policy](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
