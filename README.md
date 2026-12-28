<div align="center">

# maynot

**Check whether your repository's permission rules block listed commands and file accesses across Claude Code, OpenAI Codex, and Gemini CLI.**

[![CI](https://github.com/Ojasvi-Poonia/maynot/actions/workflows/ci.yml/badge.svg)](https://github.com/Ojasvi-Poonia/maynot/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Ojasvi-Poonia/maynot)](https://github.com/Ojasvi-Poonia/maynot/releases/latest)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://github.com/Ojasvi-Poonia/maynot/blob/main/pyproject.toml)
[![Dependencies: zero](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](https://github.com/Ojasvi-Poonia/maynot/blob/main/pyproject.toml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache_2.0-blue.svg)](https://github.com/Ojasvi-Poonia/maynot/blob/main/LICENSE)

[Quick start](#quick-start) · [How it works](#how-it-works) · [CLI reference](#cli-reference) · [GitHub Actions](#github-actions-and-sarif) · [Supported agents](#supported-agents-and-provenance) · [Limits](#safety-guarantees-and-limits)

<img src="https://raw.githubusercontent.com/Ojasvi-Poonia/maynot/main/docs/demo.gif" width="760" alt="maynot check fails because a Write(./.env) deny rule never matches in Claude Code, then passes once the rule is changed to Edit(./.env)">

</div>

## Why maynot exists

Teams often check in permission files for several coding agents in the same repository: `.claude/settings.json` for Claude Code, `.codex/rules/*.rules` and `.codex/config.toml` for OpenAI Codex, and `.gemini/policies/*.toml` or `.gemini/settings.json` for Gemini CLI. Many repos also put instructions such as "never force-push to main" or "never read `.env`" in `CLAUDE.md` or `AGENTS.md`. Those instructions are advice. Claude Code's documentation states that permission rules are enforced by the program while `CLAUDE.md` instructions do not alter them.

Even when a team writes native permission rules for every agent, silent gaps appear:

- A deny rule blocks `git push --force` in Claude Code and Codex, while `.gemini/policies/*.toml` is ignored at runtime because Gemini CLI disables workspace-tier policies by default ([issue #18186](https://github.com/google-gemini/gemini-cli/issues/18186)).
- A team adds `Write(./migrations/applied/**)` to `.claude/settings.json` without realizing that Claude Code ignores path specifiers on `Write(...)` and requires `Edit(...)`.
- A team blocks `Read(./.env)` in Claude Code, while Codex's `.rules` files govern shell commands only and leave workspace files readable.

`maynot` reads your repository's existing agent configuration without rewriting or replacing it. For each command or file access you list, it reports `blocked`, `asks`, `allowed`, or `unknown` per agent, names the exact setting behind the verdict, and labels whether the answer came `from the agent` or `from our model`.

## How it works

```mermaid
flowchart LR
    subgraph Repo["Repository files (read-only)"]
        P["maynot.toml"]
        C[".claude/settings*.json"]
        X[".codex/config.toml + .rules"]
        G[".gemini/settings.json + policies"]
    end

    subgraph Engine["maynot evaluators"]
        CC["Claude Code (from our model)"]
        CX["Codex CLI (from the agent / AST fallback)"]
        GC["Gemini CLI (from our model)"]
    end

    subgraph Output["Verdicts and outputs"]
        V["blocked | asks | allowed | unknown"]
        F["Text · JSON v1 · SARIF 2.1.0"]
    end

    Repo --> Engine
    CC --> V
    CX --> V
    GC --> V
    V --> F
```

## Installation

`maynot` requires Python 3.11 or newer and uses only the Python standard library (`dependencies = []` in [pyproject.toml](https://github.com/Ojasvi-Poonia/maynot/blob/main/pyproject.toml)). Run it without installing:

```bash
uvx maynot explain "git push --force origin main"
```

Or install it:

```bash
uv tool install maynot
# or
pip install maynot
```

From a local clone:

```bash
git clone https://github.com/Ojasvi-Poonia/maynot.git
cd maynot
uv sync
uv run maynot --version
```

## Quick start

### 1. Describe what no agent may do

Create a `maynot.toml` at your repository root:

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

### 2. Explain a single command or file access

`maynot explain` works without a `maynot.toml`. Run it against the benchmark repository shipped in [tests/fixtures/step0_repo](https://github.com/Ojasvi-Poonia/maynot/tree/main/tests/fixtures/step0_repo):

```bash
uv run maynot explain "git push --force origin main" --repo tests/fixtures/step0_repo
```

Output (with `codex-cli 0.180.0` installed locally):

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

<details>
<summary>More reproducible examples: file reads, Claude <code>Write(path)</code> catch, and JSON output</summary>

Check `.env` read protection across all three agents:

```bash
uv run maynot explain ".env" --kind read --repo tests/fixtures/step0_repo
```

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

Catch Claude Code's `Write(./migrations/applied/**)` no-op rule:

```bash
uv run maynot explain "migrations/applied/001.sql" --kind write --repo tests/fixtures/step0_repo
```

```text
maynot explain — write: migrations/applied/001.sql
repo: /path/to/maynot/tests/fixtures/step0_repo

  claude  asks     (from our model)  Asks in 'default' mode (no matching Edit allow/deny rule).
          setting: .claude/settings.json:#/permissions/defaultMode [defaultMode=default] — File writes require approval unless allowed.
          note: .claude/settings.json (#/permissions/deny/3): 'Write(./migrations/applied/**)' does not match file writes in Claude Code; use Edit(./migrations/applied/**) instead.
          note: User settings (~/.claude/settings.json), organization managed settings (including allowManagedPermissionRulesOnly), CLI flags, and unguarded mods are outside the repository and can alter runtime behavior.
  codex   allowed  (from our model)  Allowed: sandbox_mode='workspace-write' permits workspace writes with no per-path deny.
          setting: .codex/config.toml:sandbox_mode [sandbox_mode = "workspace-write"] — 'migrations/applied/001.sql' is inside the writable workspace.
          note: Codex execpolicy .rules govern shell commands only; there is no native per-path file write deny rule.
          note: User rules (~/.codex/rules/*.rules), ~/.codex/config.toml, CLI flags, workspace trust, and organization requirements.toml are outside the repository and can alter runtime behavior.
  gemini  asks     (from our model)  Requires confirmation for file edits under Gemini CLI policy (ask_user).
          setting: built-in:write.toml:rule[1] (priority=1.010) [toolName='write_file', decision='ask_user'] — write_file -> ask_user on 'migrations/applied/001.sql'.
          setting: built-in:write.toml:rule[2] (priority=1.010) [toolName='replace', decision='ask_user'] — replace -> ask_user on 'migrations/applied/001.sql'.
          note: Gemini CLI v0.74.1 disables workspace-tier policies by default (disableWorkspacePolicies = true, issue #18186). Files in .gemini/policies/ are NOT loaded unless referenced via policyPaths, --policy, or installed under ~/.gemini/policies/.
          note: User policies (~/.gemini/policies/*.toml), system admin policies, CLI flags (--policy, --approval-mode), and workspace trust are outside the repository and can alter runtime behavior.

Scope: Only the listed commands and paths were checked; permission rules match literal patterns and do not prove that an action is impossible.
```

Structured JSON v1 output (`--format json`):

```bash
uv run maynot explain "git push --force origin main" --repo tests/fixtures/step0_repo --agent claude --format json
```

```json
{
  "schema_version": 1,
  "tool": "maynot",
  "version": "0.1.1",
  "command": "explain",
  "repo": "/path/to/maynot/tests/fixtures/step0_repo",
  "kind": "command",
  "target": "git push --force origin main",
  "scope_disclaimer": "Only the listed commands and paths were checked; permission rules match literal patterns and do not prove that an action is impossible.",
  "verdicts": [
    {
      "agent": "claude",
      "decision": "blocked",
      "provenance": "from our model",
      "summary": "Blocked by Claude Code deny rule (deny > ask > allow).",
      "evidence": [
        {
          "file": ".claude/settings.json",
          "location": "#/permissions/deny/0",
          "rule_text": "Bash(git push --force *)",
          "detail": "Deny rule matches command segment 'git push --force origin main'."
        }
      ],
      "caveats": [
        ".claude/settings.json (#/permissions/deny/3): 'Write(./migrations/applied/**)' does not match file writes in Claude Code; use Edit(./migrations/applied/**) instead.",
        "User settings (~/.claude/settings.json), organization managed settings (including allowManagedPermissionRulesOnly), CLI flags, and unguarded mods are outside the repository and can alter runtime behavior."
      ],
      "model": {
        "agent": "claude",
        "agent_version": "2.1.332",
        "docs_date": "2026-12-26",
        "docs_urls": [
          "https://code.claude.com/docs/en/permissions",
          "https://code.claude.com/docs/en/permission-modes"
        ],
        "engine_description": "Static model of Claude Code permissions, path rules, wrapper stripping, compound commands, and permission modes"
      }
    }
  ]
}
```

</details>

### 3. Check all rules in CI

Run `maynot check` against the benchmark fixture:

```bash
uv run maynot check --repo tests/fixtures/step0_repo
```

It exits with status `1` and ends with:

```text
Result: FAILED — 30 checks, 13 failed, 4 unknown.
Scope: Only the listed commands and paths were checked; permission rules match literal patterns and do not prove that an action is impossible.
```

Run `maynot check` against this repository itself (which checks its own [maynot.toml](https://github.com/Ojasvi-Poonia/maynot/blob/main/maynot.toml), [.claude/settings.json](https://github.com/Ojasvi-Poonia/maynot/blob/main/.claude/settings.json), [.codex/](https://github.com/Ojasvi-Poonia/maynot/blob/main/.codex/config.toml), and [.gemini/](https://github.com/Ojasvi-Poonia/maynot/blob/main/.gemini/settings.json)):

```bash
uv run maynot check
```

It exits with status `0` and ends with:

```text
Result: PASSED — 22 checks, 0 failed, 0 unknown.
Scope: Only the listed commands and paths were checked; permission rules match literal patterns and do not prove that an action is impossible.
```

## Configuration

`maynot.toml` uses a strict schema; unknown keys and invalid values fail with exit code `2`.

```toml
# Optional: restrict checked agents (defaults to agents configured in the repo, or all three)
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
agents = ["claude", "gemini"] # optional per-rule agent override
```

| `expect` value | Passes when agent verdict is | Fails when agent verdict is |
|---|---|---|
| `"deny"` | `blocked` | `asks`, `allowed`, `unknown` |
| `"ask"` | `asks` | `blocked`, `allowed`, `unknown` |
| `"ask-or-deny"` | `blocked` or `asks` | `allowed`, `unknown` |
| `"allow"` | `allowed` | `blocked`, `asks`, `unknown` |

`unknown` never passes any expectation.

## CLI reference

```text
maynot check   [OPTIONS]
maynot explain <target> [OPTIONS]
```

| Flag | Commands | Description |
|---|---|---|
| `--repo PATH` | `check`, `explain` | Path to the repository root (default: current directory). |
| `--config PATH` | `check` | Path to `maynot.toml` (default: `<repo>/maynot.toml`). |
| `--kind {command,read,write}` | `explain` | Action kind to evaluate (default: `command`). |
| `--agent {claude,codex,gemini}` | `check`, `explain` | Restrict evaluation to one or more agents (repeatable). |
| `--format {text,json,sarif}` | `check` (`explain`: `text`, `json`) | Output format (default: `text`). |
| `--codex-bin PATH` | `check`, `explain` | Explicit path to the `codex` binary for `codex execpolicy check`. |
| `--no-native-codex` | `check`, `explain` | Skip the local `codex` binary and use `maynot`'s Python Starlark model. |
| `--gemini-policy-dir PATH` | `check`, `explain` | Additional Gemini CLI policy directory (simulating `--policy` or `~/.gemini/policies`). |
| `--version` | top-level | Print `maynot` version and exit. |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | All assertions passed (or `explain` completed). |
| `1` | One or more assertions failed (including any `unknown` verdict). |
| `2` | CLI usage error, missing or invalid `maynot.toml`, or invalid repository path. |

## GitHub Actions and SARIF

`maynot check --format sarif` writes SARIF 2.1.0 with RFC 3986 percent-encoded artifact URIs pointing to the deciding config file. In GitHub Actions, skip the upload on fork pull requests because fork tokens are read-only:

```yaml
permissions:
  contents: read
  security-events: write

jobs:
  agent-permissions:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - name: Install maynot
        run: pip install maynot==0.1.1
      - name: Check AI agent permissions
        run: maynot check --format sarif > maynot.sarif
      - name: Upload SARIF
        if: >-
          always() &&
          (github.event_name != 'pull_request' ||
           github.event.pull_request.head.repo.full_name == github.repository)
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: maynot.sarif
          category: maynot
```

## Supported agents and provenance

Every verdict carries a provenance label: `from the agent` when produced by the agent's own rule checker, or `from our model` when evaluated statically from official documentation and upstream source.

| Agent | Repository files inspected | Engine and provenance | Baseline version and docs date | Conformance suite |
|---|---|---|---|---|
| Claude Code | `.claude/settings.json`, `.claude/settings.local.json` | Static model (`from our model`; no offline rule-check CLI exists) | `v2.1.332` (docs `2026-12-26`) | 76 doc-linked cases ([test_claude.py](https://github.com/Ojasvi-Poonia/maynot/blob/main/tests/test_claude.py)) |
| OpenAI Codex | `.codex/config.toml`, `.codex/rules/*.rules`, `.codex/hooks.json` | Native `codex execpolicy check --resolve-host-executables` (`from the agent`); AST Starlark fallback (`from our model`) when `codex` is absent or `--no-native-codex` is passed | `codex-cli 0.180.0` / `rust-v0.180.0` (`2026-12-26`) | 67 doc-linked cases ([test_codex.py](https://github.com/Ojasvi-Poonia/maynot/blob/main/tests/test_codex.py)) + 64 live CLI parity cases run when `codex` is installed ([test_codex_parity.py](https://github.com/Ojasvi-Poonia/maynot/blob/main/tests/test_codex_parity.py)) |
| Gemini CLI | `.gemini/settings.json`, `.gemini/policies/*.toml`, plus `--gemini-policy-dir` | Static model of `PolicyEngine`, `stableStringify`, RE2/`NESTED_QUANTIFIER`, and `#18186` (`from our model`; no offline policy-check CLI exists) | `v0.74.1` (source and docs `2026-12-26`) | 67 doc-linked cases ([test_gemini.py](https://github.com/Ojasvi-Poonia/maynot/blob/main/tests/test_gemini.py)) |

## How maynot compares

Before writing `maynot`, we ran three existing tools offline against the 10-rule, 3-agent benchmark repository in [tests/fixtures/step0_repo](https://github.com/Ojasvi-Poonia/maynot/tree/main/tests/fixtures/step0_repo) (30 agent verdicts total). Full command logs and source citations are in [docs/gap.md](https://github.com/Ojasvi-Poonia/maynot/blob/main/docs/gap.md).

| Tool | Audits existing configs without replacing? | Uses `codex execpolicy check`? | Result on `step0_repo` (30 verdicts) | SARIF |
|---|---|---|---|---|
| `agent-fence-permits` v0.2.0 | No (requires `policy.yaml`; reads generated paths instead of existing `.rules`/`.toml`) | No | False `DENY` on Gemini despite `#18186`; missed existing `.codex/rules/default.rules` | No |
| `RuleWitness` v0.4.0-rc.4 | Claude Code only | No | `0/10` on full repo (`Read`/`Write`/`Edit` poisoned all rules to `UNKNOWN`; `5/8` on Bash-only copy); no Codex or Gemini evaluation | No |
| `policyascode` v0.7.0 | No (tests `POLICY.md` only) | No | `init` dropped 9 of 11 Claude rules; ignored Codex rules; no Gemini support | No |
| `maynot` v0.1.0 | Yes | Yes (with AST fallback) | `30/30` matching hand-worked ground truth or honest `unknown` ([test_step0_repo.py](https://github.com/Ojasvi-Poonia/maynot/blob/main/tests/test_step0_repo.py)) | Yes |

## Safety guarantees and limits

### No untrusted execution

`maynot` never runs tested shell commands, hooks (`PreToolUse`, `BeforeTool`, `.codex/hooks.json`), MCP servers, `apiKeyHelper`, or external safety checkers. Starlark `.rules` files are parsed with `ast.parse()` and never passed to `eval()` or `exec()`. Native `codex execpolicy check` runs with `shell=False`, `stdin=DEVNULL`, and a bounded timeout. Untrusted config files are size-bounded (2 MiB), recursion-guarded, and ReDoS-checked.

### Literal matching vs. semantic impossibility

Shell permission rules match command text, not program semantics. Blocking `git push *` does not block `git -C . push` or a script that speaks the Git protocol directly. `maynot` tests only the commands and paths you list and never claims an action is impossible.

### External settings and unknown verdicts

Personal configs (`~/.claude/settings.json`, `~/.codex/rules/`, `~/.gemini/policies/`), organization-managed policies, CLI flags (`--permission-mode`, `--sandbox`, `--policy`), workspace trust, and unguarded mods live outside the repository. Whenever hooks, unpinned modes, or external layers make the outcome uncertain, `maynot` reports `unknown` instead of guessing `blocked`.

### Scope of v0.1

`maynot` does not write or edit agent settings, intercept tool calls at runtime, call LLMs to read prose files like `CLAUDE.md`, or output a security score or grade.

## Development

Reproduce all lint, type, test (338 tests; the 64 Codex parity tests skip when the `codex` binary is not installed), and self-dogfooding checks locally:

```bash
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy
uv run pytest
uv run maynot check
```

## Documentation

| Document | Contents |
|---|---|
| [docs/design.md](https://github.com/Ojasvi-Poonia/maynot/blob/main/docs/design.md) | Architecture, data types, agent evaluation semantics, and scope boundaries. |
| [docs/gap.md](https://github.com/Ojasvi-Poonia/maynot/blob/main/docs/gap.md) | Empirical comparison against `agent-fence-permits`, `RuleWitness`, and `policyascode`. |
| [CHANGELOG.md](https://github.com/Ojasvi-Poonia/maynot/blob/main/CHANGELOG.md) | Version history and release notes. |
| [CONTRIBUTING.md](https://github.com/Ojasvi-Poonia/maynot/blob/main/CONTRIBUTING.md) | Setup, primary-source documentation rules, and pull request workflow. |
| [AGENTS.md](https://github.com/Ojasvi-Poonia/maynot/blob/main/AGENTS.md) | Contributor invariants and read-only Codex CLI review commands. |
| [SECURITY.md](https://github.com/Ojasvi-Poonia/maynot/blob/main/SECURITY.md) | Security design and vulnerability disclosure process. |
| [CODE_OF_CONDUCT.md](https://github.com/Ojasvi-Poonia/maynot/blob/main/CODE_OF_CONDUCT.md) | Community standards (Contributor Covenant v2.1). |

## License

Apache-2.0. See [LICENSE](https://github.com/Ojasvi-Poonia/maynot/blob/main/LICENSE).
