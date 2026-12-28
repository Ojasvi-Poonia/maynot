# Changelog

All notable changes to `maynot` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-29

First release on PyPI. The evaluators are unchanged from 0.1.0.

### Added

- Release workflow that publishes to PyPI with trusted publishing.
- Demo at the top of the README.

### Changed

- README links are absolute so they also work on PyPI.

## [0.1.0] - 2026-12-26

### Added

- **Core CLI and configuration (`maynot check`, `maynot explain`)**
  - Strict `maynot.toml` loader supporting `agents`, `[[rule]]`, `commands`, `read_files`, `write_files`, and `expect` (`deny`, `ask`, `ask-or-deny`, `allow`), with `unknown` never passing any expectation.
  - Read-only, zero-runtime-dependency Python 3.11+ standard-library implementation.
  - Deterministic exit codes (`0` pass, `1` assertion failure or `unknown`, `2` usage/config error).
- **Agent evaluators with explicit provenance (`from the agent` vs `from our model`)**
  - **Claude Code (`v2.1.332`, docs reviewed `2026-12-26`):** static evaluator for `.claude/settings.json` and `.claude/settings.local.json` modelling `deny > ask > allow`, Bash prefix/glob matching and shell segmentation, command-substitution bypass detection, `Read`/`Edit` vs non-matching `Write`/`Glob`/`Grep` path specifiers, `defaultMode` (`auto` default on `v2.1.283+`), and `PreToolUse` hook conservatism (`76` doc-linked test cases).
  - **OpenAI Codex (`codex-cli 0.180.0` / `rust-v0.180.0`):** native `codex execpolicy check --resolve-host-executables` integration (`from the agent`) with a zero-`eval` AST Starlark fallback (`from our model`) for `.codex/rules/*.rules` and `.codex/config.toml` (`67` doc-linked test cases + `64` live CLI parity test cases).
  - **Gemini CLI (`v0.74.1`, source & docs reviewed `2026-12-26`):** static evaluator for `PolicyEngine` TOML rules, tiered priorities, `stableStringify` argument matching, RE2/`NESTED_QUANTIFIER` and ReDoS safeguards, dual `write_file`/`replace` semantics, `.gemini/settings.json`, and disabled workspace-tier policies (`#18186`) (`67` doc-linked test cases).
- **Output formatters**
  - Human-readable terminal text output with exact setting citations, notes, and scope caveat.
  - Machine-readable JSON v1 schema (`--format json`).
  - SARIF 2.1.0 (`--format sarif`) with RFC 3986 percent-encoded artifact URIs for GitHub Code Scanning.
- **Verification, documentation, and CI**
  - Step 0 empirical gap analysis (`docs/gap.md`), v0.1 architecture doc (`docs/design.md`), contributor & agent review guides (`CONTRIBUTING.md`, `AGENTS.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`), and `tests/fixtures/step0_repo/` benchmark repository (`30/30` verified verdicts).
  - Self-dogfooding repository configuration (`maynot.toml`, `.claude/`, `.codex/`, `.gemini/`) and GitHub Actions CI matrix across Linux & macOS on Python 3.11–3.14 with SHA-pinned Node 24 actions and isolated wheel smoke checks.

### Security

- Never executes tested shell commands, hooks, MCP servers, `apiKeyHelper`, external safety checkers, or Starlark expressions (`ast.parse()` only; native `codex` runs with `shell=False`, `stdin=DEVNULL`, and bounded timeout).
- Enforces 2 MiB config file size bounds, AST recursion/memory error handling, and ReDoS guards for untrusted repository files.
