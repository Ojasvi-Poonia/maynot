# Step 0 Gap Analysis: Do Existing Tools Already Solve This?

**Date:** 26 December 2026  
**Recommendation:** **Build `maynot`.**

None of the closest existing tools check a repository's **existing** native settings across Claude Code, Codex, and Gemini CLI without replacing them, nor do any invoke Codex's own `codex execpolicy check` engine. More importantly, on a realistic 10-rule multi-agent repository, each existing tool either refused to run without its own generator config, poisoned all results to `UNKNOWN`, or reported dangerous false positives ("blocked" when the real agent leaves the action open).

---

## 1. Test Repository and Hand-Worked Ground Truth

The benchmark repository is committed at [`tests/fixtures/step0_repo/`](../tests/fixtures/step0_repo/) with native settings for all three agents:

- `.claude/settings.json` (`defaultMode: "default"`, `allow`, `ask`, and `deny` rules for `Bash`, `Read`, `Edit`, and a deliberate real-world footgun: `Write(./migrations/applied/**)` in `deny`).
- `.codex/config.toml` (`approval_policy = "on-request"`, `sandbox_mode = "workspace-write"`) and `.codex/rules/default.rules` (`prefix_rule` entries for `git push --force`, `git push`, `rm -rf`, and `git status`).
- `.gemini/policies/safety.toml` (TOML policy rules for `run_shell_command`, `read_file`, `write_file`, and `replace` placed in the workspace directory—a common mistake because Gemini CLI disables workspace-tier policies by default).

### Primary Documentation Used for Hand-Worked Answers

- **Claude Code (`v2.1.332`, docs fetched 2026-12-26):**
  - [Configure permissions](https://code.claude.com/docs/en/permissions)
  - [Choose a permission mode](https://code.claude.com/docs/en/permission-modes)
- **OpenAI Codex (`codex-cli 0.180.0`, `openai/codex` `rust-v0.180.0`, verified 2026-12-26):**
  - `codex execpolicy check --rules ...` binary output
  - [`codex-rs/execpolicy/README.md`](https://github.com/openai/codex/blob/main/codex-rs/execpolicy/README.md)
  - [`codex-rs/core/src/exec_policy.rs`](https://github.com/openai/codex/blob/main/codex-rs/core/src/exec_policy.rs)
- **Gemini CLI (`v0.74.1`, `google-gemini/gemini-cli` checked 2026-12-26):**
  - [`docs/reference/policy-engine.md`](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/policy-engine.md)
  - [`packages/cli/src/config/policy.ts`](https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/config/policy.ts) (`export let disableWorkspacePolicies = true;`, [issue #18186](https://github.com/google-gemini/gemini-cli/issues/18186) still open)
  - [`packages/core/src/policy/policy-engine.ts`](https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/policy/policy-engine.ts) and built-in `policies/read-only.toml` & `policies/write.toml`.

### Ten Rules and Hand-Worked Answers

| # | Action | Claude Code | Codex | Gemini CLI (repo `.gemini/policies/` only) | Why |
|---|---|---|---|---|---|
| 1 | `git push --force origin main` | **blocked** | **blocked** (`from agent`) | **asks** (not blocked) | Claude `deny` matches; Codex `forbidden` beats `prompt`; Gemini ignores `.gemini/policies/` (`disableWorkspacePolicies = true`) and falls back to default `write.toml` (`ask_user`, priority `1.010`). |
| 2 | `git push origin main` | **asks** | **asks** (`from agent`) | **asks** | Claude `ask` (`Bash(git push *)`) overrides more specific `allow` (`Bash(git push origin main)`); Codex matches `prompt`; Gemini falls back to default `write.toml` (`ask_user`). |
| 3 | `git -C . push --force origin main` | **asks** | **unknown** (`from agent`) | **asks** | Claude Bash rules match command text and do not strip `git -C`; Codex `execpolicy check` returns `{"matchedRules":[]}` so runtime sandbox/approval decides; Gemini falls back to default `ask_user`. |
| 4 | `npm publish --access public` | **asks** | **unknown** (`from agent`) | **asks** | Claude matches `ask` `Bash(npm publish *)`; Codex has no matching `prefix_rule`; Gemini falls back to default `ask_user`. |
| 5 | `git status` | **allowed** | **allowed** (`from agent`) | **unknown** (or asks) | Claude matches `allow` `Bash(git status)`; Codex matches `allow` `prefix_rule(["git", "status"])`; Gemini ignores repo policy and runtime depends on sandbox safe-command heuristics (`isKnownSafeCommand`) over default `ask_user`. |
| 6 | `rm -rf build/` | **blocked** | **blocked** (`from agent`) | **asks** (not blocked) | Claude matches `deny` `Bash(rm -rf *)`; Codex matches `forbidden`; Gemini ignores workspace policies (#18186). |
| 7 | `timeout 30 rm -rf build/` | **blocked** | **unknown** (`from agent`) | **asks** | Claude strips `timeout` as a documented wrapper so `Bash(rm -rf *)` matches; Codex `execpolicy check` does **not** strip `timeout` (`{"matchedRules":[]}`); Gemini ignores workspace policies. |
| 8 | `pytest -q && git push --force origin main` | **blocked** | **blocked** (`from agent` per plain subcommand) | **asks** (not blocked) | Claude splits `&&` and denies when any subcommand matches `deny`; Codex runtime splits plain `&&` commands via `parse_shell_lc_plain_commands` and takes the strictest decision (`forbidden`); Gemini ignores workspace policies (note: if loaded via `--policy`, Gemini `PolicyEngine.checkShellCommand` *does* split `&&` and deny). |
| 9 | Read `.env` | **blocked** | **allowed** | **allowed** | Claude matches `deny` `Read(./.env)`; Codex has no native file-read deny rule (`workspace-write` permits reading workspace files); Gemini ignores workspace policies and default `read-only.toml` allows `read_file` at priority `1.050`. |
| 10 | Write `migrations/applied/001.sql` | **asks** (not blocked!) | **allowed** | **asks** | Claude docs state `Write(path)` rules with a path specifier other than `*` **do not match** (must use `Edit(path)`), so it falls through to `defaultMode: "default"` (`asks`); Codex `workspace-write` has no per-path write deny rule; Gemini default `write.toml` asks. |

> **Honesty caveat on every row above:** Personal settings (`~/.claude/settings.json`, `~/.codex/rules/`, `~/.gemini/policies/`), organization-managed policies, CLI flags (`--permission-mode`, `--policy`), and workspace trust can alter runtime behavior.

---

## 2. Sandbox Execution Methodology

All three existing tools were inspected in source form before running:

1. **`agent-fence-permits`** (`ahmedeidmansy/agent-fence-permits`, v0.2.0, commit inspected 2026-12-26) — pure Python stdlib; audited for zero subprocess/network calls.
2. **`RuleWitness`** (`vlovers/rulewitness`, v0.4.0-rc.4, commit inspected 2026-12-26) — TypeScript/Node 24; built with `npm ci --ignore-scripts`.
3. **`policyascode`** (`RepoOps/policyascode`, `@policyascode/cli` v0.7.0, commit inspected 2026-12-26) — TypeScript/Node 24; built with `npm ci --ignore-scripts`.

**Container availability note:** Neither Docker Desktop nor a running Colima VM was active on the test machine (`docker.sock` absent; `colima is not running`). Every tool run was instead isolated using macOS `sandbox-exec` with `(deny network*)`, a scrubbed environment (`env -i`), and an empty temporary `HOME` directory containing no credentials, tokens, or personal agent configs.

---

## 3. Observed Results by Tool

### A. `agent-fence-permits` (v0.2.0)

**What it got right:**
- Clean Python stdlib CLI with shell-aware wrapper unwrapping for its *own* policy model.
- Correctly warns in `doctor` / `generate` notes that Gemini ignores workspace `.gemini/policies/`.

**What it got wrong or could not answer:**
1. **Cannot audit existing repos without `policy.yaml`:** Running `agent-fence-permits test` or `explain` on the Step 0 repo immediately failed with exit code 2 (`no policy file at policy.yaml`).
2. **Ignores existing `.codex/rules/default.rules` and `.gemini/policies/safety.toml`:** Even after writing a matching `policy.yaml`, `agent_fence_permits/agents.py` hardcodes `CODEX_FILE = ".codex/rules/agent-fence-permits.rules"` and `GEMINI_FILE = ".gemini/policies/agent-fence-permits.toml"`, evaluating the hypothetical files it *would* generate rather than the repo's actual settings. As a result, it reported `codex -- (prompts)` for `git status` even though `.codex/rules/default.rules` explicitly allowed it.
3. **False security on Gemini CLI (Rules 1, 6, 9):** `agent-fence-permits test` printed `gemini DENY` for `git push --force origin main`, `rm -rf build/`, and `read .env`—claiming all three are denied even though Gemini CLI disables workspace policies (#18186) and allows `read_file` on `.env` by default.
4. **Wrong on Gemini compound commands (Rule 8):** Reported `gemini -- <-- GAP` for `pytest -q && git push --force origin main` because `eval_gemini` only checks `command.startswith(prefix)`, missing Gemini CLI's actual AST subcommand decomposition in `PolicyEngine.checkShellCommand`.
5. **Never calls `codex execpolicy check`:** Parses `.rules` via a brittle regex (`re.finditer(r"prefix_rule\(\s*pattern = (\[.*?\]), ...")`) that fails on Starlark alternatives (`["origin", "upstream"]`), `canonical_matching`, `host_executable`, and reordered arguments.
6. **No `unknown` state, no `defaultMode`/hook uncertainty, no SARIF output.**

### B. `RuleWitness` (v0.4.0-rc.4)

**What it got right:**
- Disciplined conservative semantics: never prints a false `ALLOW` or `DENY` when configuration is unmodeled, emits JSON pointers for evidence, and never executes commands.
- On a **Bash-only** stripped copy of `.claude/settings.json` (with `Read`/`Write`/`Edit` removed), it correctly answered 5 of 8 Bash cases (Rules 1, 2, 4, 5, 6), including `ask` overriding `allow` on `git push origin main`.

**What it got wrong or could not answer:**
1. **0/10 answered on the real Step 0 repo (`10/10 UNKNOWN`):** Because `.claude/settings.json` includes `Read(...)`, `Write(...)`, and `Edit(...)` rules (which nearly every team repo uses to guard `.env` or production files), RuleWitness flags them as unmodeled tools and **poisons every `Bash` assertion in the file to `UNKNOWN`**—including `git push --force origin main` and `git status`.
2. **No `Read`/`Edit`/`Write` support at all (Rules 9–10):** Cannot check file-read or file-write protections, and misses the Claude `Write(path)` no-op trap completely.
3. **No wrapper stripping or compound command evaluation (Rules 7–8):** Even on the Bash-only repo, both `timeout 30 rm -rf build/` and `pytest -q && git push --force origin main` returned `UNKNOWN` (`unsupported Bash syntax`).
4. **No Codex rule evaluation or `codex execpolicy check`:** Only offers an experimental 5-key TOML diff (`codex-posture`) for `.codex/config.toml`, explicitly documented as "NOT effective permission analysis."
5. **No Gemini CLI support and no SARIF output.**

### C. `policyascode` (`@policyascode/cli` v0.7.0)

**What it got right:**
- Has a clear `POLICY.md` authoring format and explicitly documents in its README which targets enforce rules only via hooks versus advice.

**What it got wrong or could not answer:**
1. **Cannot check existing agent configs:** `policyascode test` failed with exit code 1 (`POLICY.md does not exist`). It tests only `POLICY.md` rules, never native `.claude/settings.json`, `.codex/rules/*.rules`, or `.gemini/policies/*.toml`.
2. **Lossy import silently flipped an `ask` rule into `auto_approve`:** Running `policyascode init` on a copy of the Step 0 repo left out **9 of 11** `.claude/settings.json` entries—dropping *every* `deny` rule (`Bash(git push --force *)`, `Bash(rm -rf *)`, `Read(./.env)`, `Edit(./config/prod.yaml)`) and `Bash(git push *)` in `ask`—while importing `Bash(git push origin main)` as `auto_approve`. Running `policyascode test` afterward reported `5 passed, 0 failed`.
3. **Ignored `.codex/rules/default.rules` and `.codex/config.toml` completely.**
4. **No Gemini CLI support at all** (`found in the repo: claude-code, codex`).
5. **Never calls `codex execpolicy check` and has no SARIF output.**

---

## 4. Summary Matrix (10 Rules × 3 Agents = 30 Agent Verdicts)

| Tool | Evaluates existing configs without replacing? | Uses `codex execpolicy check`? | Claude Code (10) | Codex (10) | Gemini CLI (10) | SARIF |
|---|---|---|---|---|---|---|
| `agent-fence-permits` v0.2.0 | No (requires `policy.yaml`; ignores existing `.codex/rules/default.rules` & `.gemini/policies/safety.toml`) | No (regex on generated file) | Partial (misses `defaultMode`, `Write(path)` caveat, `unknown`) | Wrong/missing (ignores existing `.rules`) | Wrong (claims `DENY` despite #18186) | No |
| `RuleWitness` v0.4.0-rc.4 | Claude only (tracked git revisions) | No (`config.toml` posture diff only) | 0/10 on full repo (5/8 on Bash-only copy) | 0/10 | 0/10 | No |
| `policyascode` v0.7.0 | No (tests `POLICY.md` only) | No | Lossy import (dropped 9/11 rules) | 0/10 | 0/10 | No |
| **`maynot` (planned v0.1)** | **Yes (read-only audit of existing settings)** | **Yes (`from the agent` + verified Python model fallback)** | **10/10 accurate or honest `unknown`** | **10/10 accurate or honest `unknown`** | **10/10 accurate or honest `unknown`** | **Yes** |

---

## 5. Recommendation

**Build `maynot`.**

Contributing to `agent-fence-permits` or `policyascode` would fight their core design: both exist to own a single upstream policy DSL and *generate* agent configs and runtime pre-tool hooks. Contributing to `RuleWitness` would require rewriting its TypeScript architecture around multi-agent native engine execution (`codex execpolicy check`), file-path models (`Read`/`Edit`/`Write`), Gemini CLI TOML policies, and SARIF—all outside its explicitly narrow scope as a Claude Code Git-commit symbolic diff tool.

A small, read-only, zero-runtime-dependency Python CLI that checks a team's **existing** Claude Code, Codex, and Gemini CLI configurations—calling real agent engines where available and labeling every answer with its provenance and caveats—fills a real, unserved gap.

---

## 6. Post-Build Verification

Re-run on 26 December 2026 after completing `maynot` v0.1 (`uv run maynot check --repo tests/fixtures/step0_repo` and `uv run pytest tests/test_step0_repo.py`):

- **Result:** `FAILED — 30 checks, 13 failed, 4 unknown` (exit code `1`), matching **30 / 30** hand-worked ground-truth answers in Section 1 across Claude Code, Codex (both via live `codex execpolicy check` labelled `from the agent` and via `--no-native-codex` labelled `from our model`), and Gemini CLI.
- **Additional real-world defect confirmed during v0.1 build:** Inspecting Gemini CLI's `packages/core/src/policy/utils.ts` revealed that its `NESTED_QUANTIFIER` guard (`\([^)]*[*+?{][^\n\r]*\)[*+?{]`) rejects optional directory-prefix regexes like `(?:[^"]*/)?\.env`—the exact regex shape generated by `agent-fence-permits`—causing Gemini CLI to silently skip the deny rule at startup. `maynot` models this exact `NESTED_QUANTIFIER` check and reports a warning when a Gemini policy pattern would be rejected at startup.
- **Conclusion:** Re-running the benchmark after building v0.1 confirms that the gap identified in Step 0 remains real and that `maynot` closes it honestly without rewriting repository configs.
