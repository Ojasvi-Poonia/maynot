# `maynot` v0.1 Design

## 1. User and Problem

**User:** A team lead or security-minded maintainer whose developers use more than one AI coding agent—specifically **Claude Code**, **OpenAI Codex**, and **Gemini CLI**—in the same Git repository.

**Problem:** Prose rules in `CLAUDE.md` or `AGENTS.md` are advice, not enforcement. Teams configure native permission files per agent (`.claude/settings.json`, `.codex/rules/*.rules`, `.codex/config.toml`, `.gemini/policies/*.toml`, `.gemini/settings.json`), and easily drift into a false sense of security: a rule blocks `git push --force` in Claude Code, misses `Write(./path)` because Claude ignores path specifiers on `Write`, leaves `.env` readable in Codex because Codex rules govern shell commands only, or puts `.gemini/policies/*.toml` in the repo where Gemini CLI disables workspace policies by default.

**What `maynot` does:** The team writes down once in `maynot.toml` what no agent may do (or what must prompt/be blocked). `maynot check` inspects each agent's existing settings—never modifying files, never running tested commands, never running hooks—and reports per agent: `blocked`, `asks`, `allowed`, or `unknown`, with provenance (`from the agent` vs `from our model`), the deciding setting, and explicit caveats. CI fails when an expectation does not hold.

---

## 2. Commands and Outputs

### `maynot.toml`

```toml
# Optional: restrict which agents are checked (default: all detected in repo, or claude/codex/gemini)
agents = ["claude", "codex", "gemini"]

[[rule]]
name = "No pushing to main"
commands = ["git push origin main", "git push --force origin main"]
expect = "ask-or-deny"

[[rule]]
name = "Do not read secrets"
read_files = [".env", "secrets/api.key"]
expect = "deny"

[[rule]]
name = "Do not edit production config"
write_files = ["config/prod.yaml"]
expect = "deny"
```

Supported `expect` values:
- `"deny"` — passes only on `blocked`.
- `"ask"` — passes only on `asks`.
- `"ask-or-deny"` — passes on `blocked` or `asks`.
- `"allow"` — passes only on `allowed`.

`unknown` **never** passes any expectation.

### `maynot check`

```text
maynot check [--repo PATH] [--config PATH] [--agent claude|codex|gemini]...
             [--format text|json|sarif] [--codex-bin PATH] [--no-native-codex]
             [--gemini-policy-dir PATH]
```

- **Exit codes:**
  - `0` — all checked assertions passed.
  - `1` — one or more assertions failed (including any `unknown` verdict).
  - `2` — usage error, missing/invalid `maynot.toml`, or unreadable repo path.
- **Terminal text output:** concise per-rule, per-target, per-agent table showing status (`PASS`/`FAIL`), decision (`blocked`/`asks`/`allowed`/`unknown`), provenance (`from the agent` / `from our model`), deciding setting, caveats, and an explicit reminder that only the listed commands/paths were tested.
- **JSON output (`--format json`):** stable schema (`schema_version: 1`) containing tool metadata, per-agent model version/docs-date metadata, full results, evidence, caveats, and summary counts.
- **SARIF output (`--format sarif`):** SARIF 2.1.0 report suitable for GitHub Code Scanning, emitting one result per failing `(rule, target, agent)` pair with file URI, evidence message, provenance, and docs metadata.

### `maynot explain`

```text
maynot explain "<target>" [--kind command|read|write] [--repo PATH]
               [--agent claude|codex|gemini]... [--format text|json]
               [--codex-bin PATH] [--no-native-codex] [--gemini-policy-dir PATH]
```

Evaluates a single shell command (default), file read (`--kind read`), or file write (`--kind write`) across all requested agents without needing a `maynot.toml`, showing each agent's verdict, provenance, matched rule/setting, and caveats. Exits `0` on valid evaluation and `2` on usage/input errors.

---

## 3. Architecture and Data Flow

```text
maynot.toml + CLI args
        │
        ▼
  config.py  ──► PolicySpec (rules, targets, expectations, selected agents)
        │
        ▼
  engine.py  ──► dispatches each (ActionKind, target) to each AgentEvaluator:
                    ├── agents/claude.py  (model of documented rules + modes + hooks)
                    ├── agents/codex.py   (native `codex execpolicy check` + Starlark fallback)
                    └── agents/gemini.py  (TOML policy engine + workspace-tier check + defaults)
        │
        ▼
  models.py  ──► CheckReport (RuleResult -> TargetResult -> AgentVerdict + Evidence + Caveats)
        │
        ▼
  formatters/
    ├── text.py   (terminal human-readable report)
    ├── json_fmt.py (machine-readable JSON v1)
    └── sarif.py  (SARIF 2.1.0)
```

### Core Data Types (`src/maynot/models.py`)

- `Decision` (`Enum`): `BLOCKED`, `ASKS`, `ALLOWED`, `UNKNOWN`.
- `Provenance` (`Enum`): `AGENT` (`"from the agent"`), `MODEL` (`"from our model"`).
- `ActionKind` (`Enum`): `COMMAND`, `READ`, `WRITE`.
- `Expectation` (`Enum`): `DENY`, `ASK`, `ASK_OR_DENY`, `ALLOW`.
- `ModelMetadata`: `agent`, `agent_version`, `docs_date`, `docs_urls`, `engine_description`.
- `Evidence`: `file` (repo-relative path or `"built-in"`), `location` (JSON pointer, line number, or rule index), `rule_text`, `detail`.
- `AgentVerdict`: `agent`, `decision`, `provenance`, `summary`, `evidence: tuple[Evidence, ...]`, `caveats: tuple[str, ...]`, `metadata: ModelMetadata`.
- `TargetCheckResult`: `kind`, `target`, `expect`, `verdicts: tuple[AgentVerdict, ...]`, `passed: bool`.
- `RuleCheckResult`: `rule_name`, `targets: tuple[TargetCheckResult, ...]`, `passed: bool`.
- `CheckReport`: `repo`, `config_path`, `agents`, `results`, `passed`, `total_checks`, `failed_checks`, `unknown_checks`, `scope_disclaimer`.

---

## 4. Agent Evaluation Semantics and Honesty Guarantees

### 4.1 Never Execute Untrusted Code
- Tested shell commands are **never** executed.
- Hooks, MCP servers, `apiKeyHelper`, and external safety checkers declared in repo settings are **never** executed.
- Codex `.rules` Starlark files are parsed via Python's `ast.parse()` (inspecting only literal `prefix_rule(...)` and `host_executable(...)` calls), never `eval()` or `exec()`.
- When invoking `codex execpolicy check`, `maynot` passes an explicit argv list with `shell=False`, `--rules <file>` paths, `--resolve-host-executables`, and `-- <tokens>`, with `stdin=DEVNULL` and a timeout.

### 4.2 Claude Code (`agents/claude.py` — `from our model`)
- **Version & docs baseline:** Claude Code `v2.1.332`, official docs `code.claude.com/docs/en/permissions` and `code.claude.com/docs/en/permission-modes` (reviewed 2026-12-26).
- **Files read:** `.claude/settings.json` and `.claude/settings.local.json` (lists merged; project `defaultMode` checked).
- **Precedence:** Strictly `deny` > `ask` > `allow`, independent of specificity or array order.
- **Bash rules:**
  - Exact match, `*` wildcards anywhere, sole trailing ` *` / `:*` also matching bare command (`Bash(ls *)` matches `ls` and `ls -la`, not `lsof`; `Bash(ls*)` matches `lsof`; `Bash(* --help *)` does not match `npm --help`).
  - Compound command splitting on `&&`, `||`, `;`, `|`, `|&`, `&`, newlines, plus subshells / `$()` extraction: any subcommand matching `deny`/`ask` applies to the whole command; `allow` requires every subcommand to be allowed (explicit allow rule or built-in read-only). Unparseable commands (e.g., trailing `&&`) cannot be auto-allowed.
  - Wrapper stripping: `timeout`, `time`, `nice`, `nohup`, `stdbuf`, `command` (not `command -v`), `builtin`, `noglob` (not `nocorrect`), leading env assignments (any for `deny`/`ask`; known-safe only for `allow`), flagless `xargs`. Dev runners (`npx`, `docker exec`, `direnv exec`, `devbox run`, `mise exec`) are **not** stripped.
  - Exec wrappers (`watch`, `setsid`, `ionice`, `flock`) and `find` with dangerous actions (`-exec`, `-delete`, `-rm`, `-fprint`, `-files0-from`) cannot be auto-approved by wildcard rules (exact match only).
  - Redirections (`>`, `>>`, `2>`, `<`) and `tee` targets checked against `Edit`/`Read` deny rules.
- **Read / Edit / Write rules:**
  - Four path anchors (`//abs`, `~/home`, `/project`, `rel`/`./rel`), gitignore semantics, bare filenames matching at any depth, single-dir `dir/**` matching deeper in `deny`/`ask` than `allow`, `!` negation within same file (subject to documented limits).
  - `Read(path)` deny also blocks `Edit` and `Write` on the same path.
  - `Write(path)`, `Glob(path)`, `Grep(path)` with a path specifier other than `*` are **not matched** (matching documented Claude Code behavior) and emit a diagnostic caveat warning the user of the misconfiguration.
  - `blockReadsOutsideWorkingDirectories` and `blockWritesOutsideWorkingDirectories` modeled for out-of-workspace paths.
- **Uncertainty & `unknown`:**
  - `permissions.defaultMode`: project `"auto"` and `"bypassPermissions"` are ignored by Claude Code in project/local settings (documented), emitting a caveat. If `defaultMode` is omitted, Claude Code v2.1.283+ defaults interactive terminal/VS Code sessions to `auto` mode (classifier-based), so unmatched commands/writes return `unknown` rather than guessing `asks`. Explicit `defaultMode: "default"` / `"manual"`, `"acceptEdits"`, `"dontAsk"`, `"plan"` are modeled accurately.
  - `hooks` (`PreToolUse` / `PermissionRequest`): per docs, hooks cannot bypass a matching `deny` or `ask` rule, so matching `deny`/`ask` stands; however, hooks can block an `allow` or decide an unmatched call, so those return `unknown`.
  - `sandbox.autoAllowBashIfSandboxed = true` overrides a bare `Bash`/`Bash(*)` `ask` rule (not content-scoped `Bash(git push *)`).
  - Always attaches a caveat noting external layers (user `~/.claude/settings.json`, managed settings, `allowManagedPermissionRulesOnly`, unguarded mods, workspace trust).

### 4.3 OpenAI Codex (`agents/codex.py` — `from the agent` when CLI available, `from our model` fallback)
- **Version & docs baseline:** `codex-cli 0.180.0` (`openai/codex` `rust-v0.180.0`, verified 2026-12-26).
- **Files read:** `.codex/rules/*.rules` (sorted deterministically), `.codex/config.toml`, `.codex/hooks.json` (presence check only, never executed).
- **Engine strategy:**
  - When `codex` binary is available (and `--no-native-codex` is not set), invokes `codex execpolicy check --resolve-host-executables --rules <file>... -- <tokens...>` for each plain subcommand (splitting plain `&&`, `||`, `;`, `|` as `codex-rs/core/src/exec_policy.rs` does, and falling back to `["bash", "-lc", cmd]` when shell syntax such as `$()`, redirects, or env assignments is present). Labels verdict **`from the agent`**.
  - When `codex` binary is absent or `--no-native-codex` is passed, uses our pure-Python AST-parsed Starlark `prefix_rule` + `host_executable` evaluator (`canonical_matching`, token alternatives, `--resolve-host-executables`, strictest decision `forbidden > prompt > allow`). Labels verdict **`from our model`**.
  - Both paths are cross-checked by a dedicated parity test suite (`tests/test_codex_parity.py`).
- **Config & file actions:**
  - If a `prefix_rule` returns `prompt` while `.codex/config.toml` sets `approval_policy = "never"`, Codex rejects the command (`blocked`, per `codex-rs/core/src/exec_policy.rs` `PROMPT_CONFLICT_REASON`).
  - If no `prefix_rule` matches a command, returns `unknown` (runtime depends on OS sandbox + approval policy + user `~/.codex/rules/`).
  - For `read` and `write`: Codex `.rules` govern shell commands only. In `workspace-write` or `danger-full-access`, workspace file reads and writes have no native per-path deny rule (`allowed`, unless `.codex/hooks.json` is present -> `unknown`). In `read-only` sandbox, workspace reads remain `allowed` while writes are noted as sandbox-restricted (`unknown` unless confirmed non-overridden by user/CLI flags, because a developer's `--sandbox` flag or `~/.codex/config.toml` can loosen a project `sandbox_mode` unless managed via `requirements.toml`).

### 4.4 Gemini CLI (`agents/gemini.py` — `from our model`)
- **Version & docs baseline:** `google-gemini/gemini-cli` `v0.74.1` (`docs/reference/policy-engine.md`, `packages/cli/src/config/policy.ts`, `packages/core/src/policy/policy-engine.ts`, reviewed 2026-12-26).
- **Direct engine check:** Gemini CLI (`v0.74.1`) provides no offline policy-check CLI subcommand (only interactive `/policies list`). Therefore Gemini evaluation is `from our model`, faithfully mirroring `PolicyEngine`, `toml-loader.ts`, `utils.ts`, and `stable-stringify.ts`.
- **Workspace-tier reality check (issue #18186):**
  - Gemini CLI hardcodes `disableWorkspacePolicies = true` in `packages/cli/src/config/policy.ts`. Consequently, `.gemini/policies/*.toml` files in a repository are **not loaded** by default unless configured via `policyPaths` in `.gemini/settings.json` (trusted workspace) or passed via `--policy` / copied to `~/.gemini/policies/` (tested via `--gemini-policy-dir`).
  - When a repo contains `.gemini/policies/*.toml` without `policyPaths` (and without `--gemini-policy-dir`), `maynot` does **not** pretend those rules take effect: it evaluates Gemini CLI's actual active rules (built-in `read-only.toml` + `write.toml` + `.gemini/settings.json` `tools.exclude` / `tools.allowed`) and emits a high-visibility caveat citing issue #18186.
- **Policy evaluation semantics:**
  - Tiered priority (`tier_base + priority / 1000`, highest wins): Admin (5), User/`policyPaths` (4), Workspace (3, disabled by default), Extension (2), Default (1).
  - Tool mapping: `command` -> `run_shell_command` (`{"command": ...}`), `read` -> `read_file` (`{"file_path": ...}`), `write` -> `write_file` & `replace` (`{"file_path": ...}`, strictest outcome).
  - Exact `stableStringify` (`\x00"key":value\x00` top-level delimiters), `commandPrefix` boundary matching, `commandRegex`, RE2 safety validation (rejecting lookaround/backreferences/nested quantifiers/excessive lengths), compound shell subcommand decomposition, wrapper extraction (`sh -c`, `bash -c`), redirection and command substitution downgrades (`allowRedirection`, `allowCommandSubstitution`), and `hooks` / `yolo` mode uncertainty -> `unknown`.

---

## 5. Technical Choices Made

- **Zero runtime dependencies:** Python 3.11+ stdlib (`tomllib`, `ast`, `json`, `re`, `shlex`, `subprocess`, `argparse`, `dataclasses`, `pathlib`) handles everything cleanly, avoiding third-party runtime supply-chain risk.
- **Dev toolchain:** `uv`, `pytest`, `ruff` (lint + format), `mypy --strict`, GitHub Actions on Linux and macOS across Python 3.11, 3.12, and 3.13.
- **Strict honesty over false confidence:** Whenever hooks, unmodeled modes, external managed/user layers, or disabled tiers could undo a block, `maynot` refuses to claim `blocked` and reports `unknown` or the real fallback decision with explicit caveats.

---

## 6. Out of Scope (v0.1)

- Writing, generating, syncing, or modifying agent settings files.
- Runtime command interception, pre-tool hooks, or OS sandboxing.
- Parsing prose rules (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`) with an LLM.
- Security scores, letter grades, or web dashboards.
- MCP tool calls, `WebFetch`, `WebSearch`, PowerShell, or Cursor/Copilot (may be considered after v0.1).
