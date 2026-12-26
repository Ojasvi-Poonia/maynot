"""Gemini CLI policy engine evaluator (modelled from upstream source & docs).

Primary sources (reviewed 2026-12-26 against google-gemini/gemini-cli v0.74.1):
- https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/policy-engine.md
- https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/config/policy.ts
- https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/policy/policy-engine.ts
- https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/policy/toml-loader.ts
- https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/policy/utils.ts
- https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/policy/stable-stringify.ts
- https://github.com/google-gemini/gemini-cli/issues/18186
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from maynot.models import (
    ActionKind,
    AgentName,
    AgentVerdict,
    Decision,
    EvalOptions,
    Evidence,
    ModelMetadata,
    Provenance,
)
from maynot.shell import parse_shell_command, tokenize_shell

GEMINI_DOCS_POLICY = (
    "https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/policy-engine.md"
)
GEMINI_SRC_ENGINE = (
    "https://github.com/google-gemini/gemini-cli/blob/main/"
    "packages/core/src/policy/policy-engine.ts"
)
GEMINI_SRC_CLI_POLICY = (
    "https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/config/policy.ts"
)
GEMINI_ISSUE_18186 = "https://github.com/google-gemini/gemini-cli/issues/18186"

GEMINI_METADATA = ModelMetadata(
    agent="gemini",
    agent_version="0.74.1",
    docs_date="2026-12-26",
    docs_urls=(GEMINI_DOCS_POLICY, GEMINI_SRC_ENGINE, GEMINI_SRC_CLI_POLICY, GEMINI_ISSUE_18186),
    engine_description=(
        "Static model of Gemini CLI PolicyEngine (tiered TOML priorities, stableStringify, "
        "RE2 validation, shell decomposition, and workspace-tier disabled caveat #18186); "
        "Gemini CLI provides no offline policy-check CLI command"
    ),
)

DEFAULT_TIER = 1
EXTENSION_TIER = 2
WORKSPACE_TIER = 3
USER_TIER = 4
ADMIN_TIER = 5

_EXTERNAL_CAVEAT = (
    "User policies (~/.gemini/policies/*.toml), system admin policies, CLI flags (--policy, "
    "--approval-mode), and workspace trust are outside the repository and can alter runtime "
    "behavior."
)
_WORKSPACE_DISABLED_CAVEAT = (
    "Gemini CLI v0.74.1 disables workspace-tier policies by default "
    "(disableWorkspacePolicies = true, issue #18186). Files in .gemini/policies/ are NOT "
    "loaded unless referenced via policyPaths, --policy, or installed under ~/.gemini/policies/."
)

_MAX_PATTERN_LENGTH = 2048
_MAX_POLICY_FILE_BYTES = 2 * 1024 * 1024
_MAX_WRAPPER_DEPTH = 5
_VALID_DECISIONS = frozenset({"allow", "deny", "ask_user"})
_VALID_MODES = frozenset({"default", "autoEdit", "plan", "yolo"})

# Regex validation mirroring google-gemini/gemini-cli packages/core/src/policy/utils.ts
# plus quantified-alternation guard to prevent Python `re` NFA catastrophic backtracking.
_UNSUPPORTED_RE2_CONSTRUCTS = re.compile(r"\(\?[=!<]|\\[1-9]|\\u[0-9A-Fa-f]{4}")
_NESTED_QUANTIFIER_RE = re.compile(r"\([^)]*[*+?{][^\n\r]*\)[*+?{]")
_QUANTIFIED_ALT_RE = re.compile(r"\([^)]*\|[^)]*\)[*+?{]")
_LARGE_REPETITION_RE = re.compile(r"\{(\d+)(?:,(\d*))?\}")

# Whitespace characters matching JavaScript \s in utils.ts COMMAND_PREFIX_BOUNDARY
_JS_WS = r"\s\x0b\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_CMD_PREFIX_BOUNDARY = rf'(?:[{_JS_WS}"]|\\")'

# Known-safe read-only shell commands that Gemini CLI's sandboxManager.isKnownSafeCommand
# can upgrade from default ASK_USER -> ALLOW when no explicit rule matched.
_GEMINI_SAFE_COMMANDS = frozenset(
    {
        "ls",
        "pwd",
        "echo",
        "cat",
        "head",
        "tail",
        "wc",
        "stat",
        "which",
        "whoami",
        "date",
        "uname",
    }
)
_GEMINI_SAFE_GIT_SUBCMDS = frozenset({"status", "log", "diff", "show", "rev-parse", "branch"})


@dataclass(frozen=True)
class GeminiRule:
    """A compiled Gemini CLI PolicyRule."""

    source_file: str
    rule_index: int
    tier: int
    raw_priority: int
    final_priority: float
    tool_name: str
    decision: str  # "allow" | "deny" | "ask_user"
    args_pattern_raw: str | None
    args_regex: re.Pattern[str] | None
    modes: tuple[str, ...]
    interactive: bool | None
    allow_redirection: bool
    allow_command_substitution: bool
    deny_message: str | None
    mcp_name: str | None
    subagent: str | None
    has_annotations: bool


@dataclass(frozen=True)
class _GeminiLoadedConfig:
    rules: tuple[GeminiRule, ...]
    approval_mode: str
    has_hooks: bool
    has_external_checker: bool
    warnings: tuple[str, ...]
    parse_error: Evidence | None


def stable_stringify(obj: dict[str, Any]) -> str:
    """Reproduce Gemini CLI `stableStringify` for top-level tool arguments.

    Keys are sorted lexicographically and each top-level `"key":value` pair is
    wrapped in `\\x00...\\x00` structural delimiters.
    """
    pairs: list[str] = []
    for key in sorted(obj):
        val = obj[key]
        if val is None:
            encoded_val = "null"
        else:
            encoded_val = json.dumps(val, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
        pair = f"{json.dumps(key, ensure_ascii=False)}:{encoded_val}"
        pairs.append(f"\x00{pair}\x00")
    return "{" + ",".join(pairs) + "}"


def _escape_re2_literal(text: str) -> str:
    special = set('-[\\]{}()*+?.,\\^$|#"\t\n\v\f\r ')
    out: list[str] = []
    for ch in text:
        if ch in special:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _translate_re2_hex_escapes(pattern: str) -> str:
    """Convert RE2 `\\x{XXXX}` escapes into literal Unicode characters for Python `re`."""
    return re.sub(
        r"\\x\{([0-9A-Fa-f]+)\}",
        lambda m: chr(int(m.group(1), 16)),
        pattern,
    )


def compile_gemini_regex(
    pattern: str, authored_pattern: str | None = None
) -> tuple[re.Pattern[str] | None, str | None]:
    """Validate and compile a Gemini RE2-compatible argsPattern safely."""
    authored = pattern if authored_pattern is None else authored_pattern
    if len(pattern) > _MAX_PATTERN_LENGTH:
        return None, f"Pattern exceeds {_MAX_PATTERN_LENGTH} characters"
    if _UNSUPPORTED_RE2_CONSTRUCTS.search(authored):
        return (
            None,
            "Pattern uses syntax unsupported by RE2 (lookaround, backreference, or \\uXXXX)",
        )
    if _NESTED_QUANTIFIER_RE.search(authored):
        return None, "Pattern contains a restricted nested quantifier"
    if _QUANTIFIED_ALT_RE.search(authored):
        return (
            None,
            "Pattern contains a quantified alternation that cannot be guaranteed "
            "linear-time in Python re",
        )

    total_reps = 0
    for m in _LARGE_REPETITION_RE.finditer(authored):
        lo = int(m.group(1))
        hi = int(m.group(2)) if m.group(2) else lo
        if lo > 1000 or hi > 1000:
            return None, "RE2 repetition count exceeds 1000"
        total_reps += max(lo, hi)
    if total_reps > 1800:
        return None, "Compiled pattern size exceeds Gemini CLI instruction limit"

    translated = _translate_re2_hex_escapes(pattern)
    try:
        return re.compile(translated), None
    except re.error as exc:
        return None, f"Invalid regex syntax: {exc}"


def build_command_prefix_pattern(prefix: str) -> str:
    """Mirror `buildArgsPatterns` in Gemini CLI `packages/core/src/policy/utils.ts`."""
    encoded = json.dumps(prefix, ensure_ascii=False)
    open_quote_prefix = encoded[:-1]
    escaped = _escape_re2_literal(f'"command":{open_quote_prefix}')
    return rf"\x00{escaped}{_CMD_PREFIX_BOUNDARY}"


def build_command_regex_pattern(command_regex: str) -> str:
    """Mirror `buildArgsPatterns` for `commandRegex` in `utils.ts`."""
    return rf'\x00"command":"(?:{command_regex})'


def _builtin_default_rules() -> list[GeminiRule]:
    """Built-in rules from Gemini CLI `policies/read-only.toml`, `write.toml`, `yolo.toml`."""
    rules: list[GeminiRule] = []
    # read-only.toml (priority 50 -> 1.050)
    rules.append(
        GeminiRule(
            source_file="built-in:read-only.toml",
            rule_index=0,
            tier=DEFAULT_TIER,
            raw_priority=50,
            final_priority=DEFAULT_TIER + 50 / 1000,
            tool_name="read_file",
            decision="allow",
            args_pattern_raw=None,
            args_regex=None,
            modes=(),
            interactive=None,
            allow_redirection=False,
            allow_command_substitution=False,
            deny_message=None,
            mcp_name=None,
            subagent=None,
            has_annotations=False,
        )
    )
    # write.toml interactive defaults (priority 10 -> 1.010)
    for idx, tool in enumerate(("run_shell_command", "write_file", "replace")):
        rules.append(
            GeminiRule(
                source_file="built-in:write.toml",
                rule_index=idx,
                tier=DEFAULT_TIER,
                raw_priority=10,
                final_priority=DEFAULT_TIER + 10 / 1000,
                tool_name=tool,
                decision="ask_user",
                args_pattern_raw=None,
                args_regex=None,
                modes=(),
                interactive=True,
                allow_redirection=False,
                allow_command_substitution=False,
                deny_message=None,
                mcp_name=None,
                subagent=None,
                has_annotations=False,
            )
        )
    # write.toml autoEdit overrides (priority 15 -> 1.015)
    for idx, tool in enumerate(("write_file", "replace"), start=10):
        rules.append(
            GeminiRule(
                source_file="built-in:write.toml",
                rule_index=idx,
                tier=DEFAULT_TIER,
                raw_priority=15,
                final_priority=DEFAULT_TIER + 15 / 1000,
                tool_name=tool,
                decision="allow",
                args_pattern_raw=None,
                args_regex=None,
                modes=("autoEdit",),
                interactive=None,
                allow_redirection=False,
                allow_command_substitution=False,
                deny_message=None,
                mcp_name=None,
                subagent=None,
                has_annotations=False,
            )
        )
    # plan.toml denies write tools in plan mode (priority 100 -> 1.100)
    for idx, tool in enumerate(("write_file", "replace", "run_shell_command")):
        rules.append(
            GeminiRule(
                source_file="built-in:plan.toml",
                rule_index=idx,
                tier=DEFAULT_TIER,
                raw_priority=100,
                final_priority=DEFAULT_TIER + 100 / 1000,
                tool_name=tool,
                decision="deny",
                args_pattern_raw=None,
                args_regex=None,
                modes=("plan",),
                interactive=None,
                allow_redirection=False,
                allow_command_substitution=False,
                deny_message="Blocked in plan mode",
                mcp_name=None,
                subagent=None,
                has_annotations=False,
            )
        )
    # yolo.toml allow-all (priority 999 -> 1.999)
    rules.append(
        GeminiRule(
            source_file="built-in:yolo.toml",
            rule_index=0,
            tier=DEFAULT_TIER,
            raw_priority=999,
            final_priority=DEFAULT_TIER + 999 / 1000,
            tool_name="*",
            decision="allow",
            args_pattern_raw=None,
            args_regex=None,
            modes=("yolo",),
            interactive=None,
            allow_redirection=True,
            allow_command_substitution=True,
            deny_message=None,
            mcp_name=None,
            subagent=None,
            has_annotations=False,
        )
    )
    return rules


def _load_toml_policy_path(
    target_path: Path,
    repo: Path,
    tier: int,
    warnings: list[str],
) -> tuple[list[GeminiRule], bool]:
    """Load all `.toml` policy files from *target_path* (file or directory)."""
    files: list[Path] = []
    if target_path.is_dir():
        files = sorted(p for p in target_path.iterdir() if p.is_file() and p.suffix == ".toml")
    elif target_path.is_file() and target_path.suffix == ".toml":
        files = [target_path]
    else:
        return [], False

    rules: list[GeminiRule] = []
    has_external_checker = False

    for fpath in files:
        try:
            rel = fpath.resolve().relative_to(repo.resolve()).as_posix()
        except ValueError:
            rel = str(fpath)

        try:
            if fpath.stat().st_size > _MAX_POLICY_FILE_BYTES:
                warnings.append(
                    f"{rel}: policy file exceeds {_MAX_POLICY_FILE_BYTES} byte size limit; skipped."
                )
                continue
            parsed = tomllib.loads(fpath.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError) as exc:
            warnings.append(f"{rel}: failed to parse TOML policy ({exc}); file skipped.")
            continue

        checkers = parsed.get("safety_checker")
        if isinstance(checkers, list):
            for chk in checkers:
                if isinstance(chk, dict):
                    inner = chk.get("checker")
                    if isinstance(inner, dict) and inner.get("type") == "external":
                        has_external_checker = True

        raw_rules = parsed.get("rule")
        if not isinstance(raw_rules, list):
            continue

        for idx, entry in enumerate(raw_rules):
            if not isinstance(entry, dict):
                warnings.append(f"{rel} rule #{idx + 1}: expected a TOML table; skipped.")
                continue

            tool_raw = entry.get("toolName")
            if isinstance(tool_raw, str):
                tool_names = [tool_raw]
            elif isinstance(tool_raw, list) and all(isinstance(t, str) for t in tool_raw):
                tool_names = list(tool_raw)
            else:
                warnings.append(f"{rel} rule #{idx + 1}: missing/invalid toolName; skipped.")
                continue

            decision = entry.get("decision")
            if not isinstance(decision, str) or decision not in _VALID_DECISIONS:
                warnings.append(f"{rel} rule #{idx + 1}: invalid decision {decision!r}; skipped.")
                continue

            priority = entry.get("priority")
            if (
                isinstance(priority, bool)
                or not isinstance(priority, int)
                or priority < 0
                or priority > 999
            ):
                warnings.append(
                    f"{rel} rule #{idx + 1}: priority must be an integer in [0, 999]; skipped."
                )
                continue

            cmd_prefix = entry.get("commandPrefix")
            cmd_regex = entry.get("commandRegex")
            args_pattern = entry.get("argsPattern")

            # Mutual exclusivity and toolName restrictions (toml-loader.ts)
            if cmd_prefix is not None or cmd_regex is not None:
                if tool_raw != "run_shell_command":
                    warnings.append(
                        f"{rel} rule #{idx + 1}: commandPrefix/commandRegex require "
                        'toolName = "run_shell_command"; skipped.'
                    )
                    continue
                if args_pattern is not None or (cmd_prefix is not None and cmd_regex is not None):
                    warnings.append(
                        f"{rel} rule #{idx + 1}: commandPrefix, commandRegex, and argsPattern "
                        "are mutually exclusive; skipped."
                    )
                    continue

            modes_raw = entry.get("modes")
            modes: tuple[str, ...] = ()
            if modes_raw is not None:
                if isinstance(modes_raw, list) and all(
                    isinstance(m, str) and m in _VALID_MODES for m in modes_raw
                ):
                    modes = tuple(modes_raw)
                else:
                    warnings.append(f"{rel} rule #{idx + 1}: invalid modes; skipped.")
                    continue

            interactive_raw = entry.get("interactive")
            interactive: bool | None = (
                interactive_raw if isinstance(interactive_raw, bool) else None
            )

            allow_redir = bool(entry.get("allowRedirection", entry.get("allow_redirection", False)))
            allow_sub = bool(
                entry.get(
                    "allowCommandSubstitution", entry.get("allow_command_substitution", False)
                )
            )
            deny_msg_raw = entry.get("denyMessage", entry.get("deny_message"))
            deny_msg = deny_msg_raw if isinstance(deny_msg_raw, str) else None
            mcp_name = entry.get("mcpName") if isinstance(entry.get("mcpName"), str) else None
            subagent = entry.get("subagent") if isinstance(entry.get("subagent"), str) else None
            has_annotations = isinstance(entry.get("toolAnnotations"), dict) and bool(
                entry["toolAnnotations"]
            )

            # Build (full_pattern, authored_pattern) pairs
            pattern_specs: list[tuple[str | None, str | None]] = []
            if cmd_prefix is not None:
                prefixes = [cmd_prefix] if isinstance(cmd_prefix, str) else list(cmd_prefix)
                if not all(isinstance(p, str) for p in prefixes):
                    warnings.append(f"{rel} rule #{idx + 1}: invalid commandPrefix; skipped.")
                    continue
                for p in prefixes:
                    pattern_specs.append((build_command_prefix_pattern(p), None))
            elif cmd_regex is not None:
                if not isinstance(cmd_regex, str):
                    warnings.append(f"{rel} rule #{idx + 1}: invalid commandRegex; skipped.")
                    continue
                pattern_specs.append((build_command_regex_pattern(cmd_regex), cmd_regex))
            elif args_pattern is not None:
                if not isinstance(args_pattern, str):
                    warnings.append(f"{rel} rule #{idx + 1}: invalid argsPattern; skipped.")
                    continue
                pattern_specs.append((args_pattern, args_pattern))
            else:
                pattern_specs.append((None, None))

            final_priority = tier + (priority / 1000.0)
            for tname in tool_names:
                for full_pat, authored_pat in pattern_specs:
                    compiled: re.Pattern[str] | None = None
                    if full_pat is not None:
                        if authored_pat is None:
                            # CLI-generated pattern from escaped commandPrefix
                            compiled = re.compile(_translate_re2_hex_escapes(full_pat))
                        else:
                            compiled, err = compile_gemini_regex(full_pat, authored_pat)
                            if err is not None:
                                warnings.append(
                                    f"{rel} rule #{idx + 1}: skipped invalid pattern ({err})."
                                )
                                continue
                    rules.append(
                        GeminiRule(
                            source_file=rel,
                            rule_index=idx,
                            tier=tier,
                            raw_priority=priority,
                            final_priority=final_priority,
                            tool_name=tname,
                            decision=decision,
                            args_pattern_raw=full_pat,
                            args_regex=compiled,
                            modes=modes,
                            interactive=interactive,
                            allow_redirection=allow_redir,
                            allow_command_substitution=allow_sub,
                            deny_message=deny_msg,
                            mcp_name=mcp_name,
                            subagent=subagent,
                            has_annotations=has_annotations,
                        )
                    )

    return rules, has_external_checker


def _load_gemini_config(repo: Path, options: EvalOptions) -> _GeminiLoadedConfig:
    warnings: list[str] = []
    rules: list[GeminiRule] = _builtin_default_rules()
    approval_mode = "default"
    has_hooks = False
    has_external_checker = False
    explicit_policy_paths: list[Path] = []
    explicit_admin_paths: list[Path] = []

    settings_path = repo / ".gemini" / "settings.json"
    if settings_path.exists():
        try:
            if settings_path.stat().st_size > _MAX_POLICY_FILE_BYTES:
                return _GeminiLoadedConfig(
                    rules=(),
                    approval_mode="default",
                    has_hooks=False,
                    has_external_checker=False,
                    warnings=(),
                    parse_error=Evidence(
                        file=".gemini/settings.json",
                        location="",
                        rule_text="",
                        detail=(
                            f".gemini/settings.json exceeds {_MAX_POLICY_FILE_BYTES} "
                            "byte size limit."
                        ),
                    ),
                )
            data = json.loads(settings_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            return _GeminiLoadedConfig(
                rules=(),
                approval_mode="default",
                has_hooks=False,
                has_external_checker=False,
                warnings=(),
                parse_error=Evidence(
                    file=".gemini/settings.json",
                    location="",
                    rule_text="",
                    detail=f"Failed to parse .gemini/settings.json: {exc}",
                ),
            )

        if not isinstance(data, dict):
            return _GeminiLoadedConfig(
                rules=(),
                approval_mode="default",
                has_hooks=False,
                has_external_checker=False,
                warnings=(),
                parse_error=Evidence(
                    file=".gemini/settings.json",
                    location="#",
                    rule_text="",
                    detail=".gemini/settings.json must be a JSON object.",
                ),
            )

        # Approval mode
        general = data.get("general")
        mode_raw = (
            general.get("defaultApprovalMode")
            if isinstance(general, dict) and "defaultApprovalMode" in general
            else data.get("approvalMode")
        )
        if isinstance(mode_raw, str):
            if mode_raw in _VALID_MODES:
                approval_mode = mode_raw
            else:
                warnings.append(f"Unrecognized Gemini approval mode {mode_raw!r}.")
                approval_mode = "<unknown>"

        # policyPaths (User tier 4) and adminPolicyPaths (Admin tier 5)
        raw_pp = data.get("policyPaths")
        if isinstance(raw_pp, list):
            for item in raw_pp:
                if isinstance(item, str) and item.strip():
                    p = Path(os.path.expanduser(item.strip()))
                    explicit_policy_paths.append(p if p.is_absolute() else (repo / p))

        raw_ap = data.get("adminPolicyPaths")
        if isinstance(raw_ap, list):
            for item in raw_ap:
                if isinstance(item, str) and item.strip():
                    p = Path(os.path.expanduser(item.strip()))
                    explicit_admin_paths.append(p if p.is_absolute() else (repo / p))

        # Legacy tools.exclude (4.4) and tools.allowed (4.3)
        tools_cfg = data.get("tools")
        if isinstance(tools_cfg, dict):
            excluded = tools_cfg.get("exclude")
            if isinstance(excluded, list):
                for idx, tool in enumerate(excluded):
                    if isinstance(tool, str) and tool.strip():
                        rules.append(
                            GeminiRule(
                                source_file=".gemini/settings.json",
                                rule_index=idx,
                                tier=USER_TIER,
                                raw_priority=400,
                                final_priority=USER_TIER + 0.4,
                                tool_name=tool.strip(),
                                decision="deny",
                                args_pattern_raw=None,
                                args_regex=None,
                                modes=(),
                                interactive=None,
                                allow_redirection=False,
                                allow_command_substitution=False,
                                deny_message="Excluded via tools.exclude",
                                mcp_name=None,
                                subagent=None,
                                has_annotations=False,
                            )
                        )
            allowed = tools_cfg.get("allowed")
            if isinstance(allowed, list):
                for idx, tool in enumerate(allowed):
                    if isinstance(tool, str) and tool.strip():
                        rules.append(
                            GeminiRule(
                                source_file=".gemini/settings.json",
                                rule_index=idx,
                                tier=USER_TIER,
                                raw_priority=300,
                                final_priority=USER_TIER + 0.3,
                                tool_name=tool.strip(),
                                decision="allow",
                                args_pattern_raw=None,
                                args_regex=None,
                                modes=(),
                                interactive=None,
                                allow_redirection=False,
                                allow_command_substitution=False,
                                deny_message=None,
                                mcp_name=None,
                                subagent=None,
                                has_annotations=False,
                            )
                        )

        # Hooks check (BeforeTool / AfterTool — never executed)
        hooks_cfg = data.get("hooks")
        if isinstance(hooks_cfg, dict) and hooks_cfg.get("BeforeTool"):
            has_hooks = True

    # Load explicit `--gemini-policy-dir` as User tier (4)
    if options.gemini_policy_dir is not None:
        loaded, ext_chk = _load_toml_policy_path(
            options.gemini_policy_dir, repo, USER_TIER, warnings
        )
        rules.extend(loaded)
        has_external_checker = has_external_checker or ext_chk

    for pp in explicit_policy_paths:
        loaded, ext_chk = _load_toml_policy_path(pp, repo, USER_TIER, warnings)
        rules.extend(loaded)
        has_external_checker = has_external_checker or ext_chk

    for ap in explicit_admin_paths:
        loaded, ext_chk = _load_toml_policy_path(ap, repo, ADMIN_TIER, warnings)
        rules.extend(loaded)
        has_external_checker = has_external_checker or ext_chk

    # Detect disabled workspace `.gemini/policies/*.toml` files!
    ws_dir = repo / ".gemini" / "policies"
    if ws_dir.is_dir():
        ws_tomls = sorted(p for p in ws_dir.iterdir() if p.is_file() and p.suffix == ".toml")
        if ws_tomls:
            ws_resolved = ws_dir.resolve()
            explicit_resolved = {
                p.resolve() for p in (*explicit_policy_paths, *explicit_admin_paths)
            }
            if options.gemini_policy_dir is not None:
                explicit_resolved.add(options.gemini_policy_dir.resolve())
            if ws_resolved not in explicit_resolved:
                warnings.append(_WORKSPACE_DISABLED_CAVEAT)

    # Sort descending by final_priority (stable sort keeps file order on ties)
    rules.sort(key=lambda r: r.final_priority, reverse=True)

    return _GeminiLoadedConfig(
        rules=tuple(rules),
        approval_mode=approval_mode,
        has_hooks=has_hooks,
        has_external_checker=has_external_checker,
        warnings=tuple(dict.fromkeys(warnings)),
        parse_error=None,
    )


def _rule_matches_tool_call(
    rule: GeminiRule,
    tool_name: str,
    stringified_args: str,
    approval_mode: str,
    *,
    interactive: bool = True,
) -> bool:
    if rule.modes and approval_mode not in rule.modes:
        return False
    if rule.subagent is not None:
        return False
    if rule.mcp_name is not None:
        return False
    if rule.has_annotations:
        return False
    if rule.interactive is not None and rule.interactive != interactive:
        return False
    if rule.tool_name != "*" and rule.tool_name != tool_name:
        return False
    return rule.args_regex is None or rule.args_regex.search(stringified_args) is not None


def _find_matching_rule(
    rules: tuple[GeminiRule, ...],
    tool_name: str,
    args: dict[str, Any],
    approval_mode: str,
) -> GeminiRule | None:
    blob = stable_stringify(args)
    for rule in rules:
        if _rule_matches_tool_call(rule, tool_name, blob, approval_mode):
            return rule
    return None


def _strip_shell_wrapper_payload(segment: str) -> str | None:
    """Extract inner command from `sh -c '...'`, `bash -c '...'`, `bash -lc '...'`, etc."""
    tokens = tokenize_shell(segment)
    if not tokens or len(tokens) < 3:
        return None
    prog = posixpath.basename(tokens[0])
    if prog not in ("sh", "bash", "zsh", "dash"):
        return None
    i = 1
    while i < len(tokens) - 1:
        tok = tokens[i]
        if tok in ("-c", "-lc", "-cl", "-ec", "-ce", "-xc"):
            return tokens[i + 1]
        if tok.startswith("-"):
            i += 1
            continue
        break
    return None


def _is_known_safe_gemini_command(command: str) -> bool:
    parsed = parse_shell_command(command)
    if parsed.parse_error or parsed.has_redirection or parsed.has_command_substitution:
        return False
    if len(parsed.subcommands) != 1:
        return False
    tokens = tokenize_shell(parsed.subcommands[0])
    if not tokens:
        return False
    head = tokens[0]
    if head in _GEMINI_SAFE_COMMANDS:
        return True
    return head == "git" and len(tokens) >= 2 and tokens[1] in _GEMINI_SAFE_GIT_SUBCMDS


def _eval_shell_recursive(
    rules: tuple[GeminiRule, ...],
    command: str,
    approval_mode: str,
    depth: int = 0,
) -> tuple[str, GeminiRule | None, bool]:
    """Mirror `PolicyEngine.checkShellCommand` recursively.

    Returns `(decision_str, matched_rule, downgraded_by_shell_guard)`.
    """
    matched = _find_matching_rule(rules, "run_shell_command", {"command": command}, approval_mode)
    rule_dec = matched.decision if matched is not None else "ask_user"

    if rule_dec == "deny":
        return "deny", matched, False

    if depth >= _MAX_WRAPPER_DEPTH:
        return "ask_user", None, True

    parsed = parse_shell_command(command)
    if parsed.parse_error or not parsed.subcommands:
        if approval_mode == "yolo":
            if matched is not None and matched.args_regex is not None:
                return "deny", matched, True
            return "allow", matched, False
        return "ask_user", matched, True

    aggregate = rule_dec
    responsible = matched
    downgraded = False

    # Redirection downgrade (policy-engine.ts shouldDowngradeForRedirection)
    if parsed.has_redirection and not (matched and matched.allow_redirection):
        has_pattern = matched is not None and matched.args_regex is not None
        if (has_pattern or approval_mode not in ("autoEdit", "yolo")) and aggregate == "allow":
            aggregate = "ask_user"
            responsible = None
            downgraded = True

    # Command substitution downgrade (policy-engine.ts shouldDowngradeForCommandSubstitution)
    if parsed.has_command_substitution and not (matched and matched.allow_command_substitution):
        has_pattern = matched is not None and matched.args_regex is not None
        if (has_pattern or approval_mode != "yolo") and aggregate == "allow":
            aggregate = "ask_user"
            responsible = None
            downgraded = True

    is_compound = len(parsed.subcommands) > 1
    all_subs_explicitly_allowed = True
    last_allowed_sub_rule: GeminiRule | None = None
    evaluated_subs = 0

    for sub in parsed.subcommands:
        inner = _strip_shell_wrapper_payload(sub)
        if inner is not None and inner.strip() != sub.strip():
            evaluated_subs += 1
            w_dec, w_rule, w_down = _eval_shell_recursive(rules, inner, approval_mode, depth + 1)
            if w_dec == "deny":
                return "deny", w_rule, w_down
            if w_dec == "ask_user":
                all_subs_explicitly_allowed = False
                if aggregate == "allow" or responsible is None:
                    responsible = w_rule
                aggregate = "ask_user"
                downgraded = downgraded or w_down
            elif w_dec == "allow" and w_rule is not None and w_rule.args_regex is not None:
                last_allowed_sub_rule = w_rule
            else:
                all_subs_explicitly_allowed = False

        if is_compound:
            evaluated_subs += 1
            s_dec, s_rule, s_down = _eval_shell_recursive(rules, sub, approval_mode, depth)
            if s_dec == "deny":
                return "deny", s_rule, s_down
            if s_dec == "ask_user":
                all_subs_explicitly_allowed = False
                if aggregate == "allow" or responsible is None:
                    responsible = s_rule
                aggregate = "ask_user"
                downgraded = downgraded or s_down
            elif s_dec == "allow" and s_rule is not None and s_rule.args_regex is not None:
                last_allowed_sub_rule = s_rule
            else:
                all_subs_explicitly_allowed = False
        elif inner is None:
            all_subs_explicitly_allowed = False

    # Also check nested command substitution payloads for deny/ask_user
    for nested in parsed.nested_commands:
        n_dec, n_rule, n_down = _eval_shell_recursive(rules, nested, approval_mode, depth + 1)
        if n_dec == "deny":
            return "deny", n_rule, n_down
        if n_dec == "ask_user":
            all_subs_explicitly_allowed = False
            if aggregate == "allow":
                aggregate = "ask_user"
                responsible = n_rule
                downgraded = downgraded or n_down

    # Upgrade catch-all ASK_USER to ALLOW when every decomposed subcommand explicitly matched ALLOW
    if (
        aggregate == "ask_user"
        and (matched is None or matched.args_regex is None)
        and not downgraded
        and evaluated_subs > 0
        and all_subs_explicitly_allowed
    ):
        aggregate = "allow"
        responsible = last_allowed_sub_rule

    return aggregate, responsible, downgraded


def _rule_evidence(rule: GeminiRule, detail: str) -> Evidence:
    return Evidence(
        file=rule.source_file,
        location=f"rule[{rule.rule_index}] (priority={rule.final_priority:.3f})",
        rule_text=f"toolName={rule.tool_name!r}, decision={rule.decision!r}",
        detail=detail,
    )


def _normalize_gemini_file_path(target: str) -> str:
    cleaned = target.replace("\\", "/")
    if cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


class GeminiEvaluator:
    """Static evaluator for Gemini CLI policies and `.gemini/settings.json`."""

    name: AgentName = "gemini"
    metadata: ModelMetadata = GEMINI_METADATA

    def detect(self, repo: Path) -> bool:
        return (repo / ".gemini" / "settings.json").exists() or (
            repo / ".gemini" / "policies"
        ).is_dir()

    def evaluate(
        self,
        repo: Path,
        kind: ActionKind,
        target: str,
        options: EvalOptions,
    ) -> AgentVerdict:
        cfg = _load_gemini_config(repo, options)
        if cfg.parse_error is not None:
            return AgentVerdict(
                agent="gemini",
                decision=Decision.UNKNOWN,
                provenance=Provenance.MODEL,
                summary="Could not parse .gemini/settings.json.",
                evidence=(cfg.parse_error,),
                caveats=(_EXTERNAL_CAVEAT,),
                metadata=self.metadata,
            )

        if cfg.approval_mode == "<unknown>":
            return AgentVerdict(
                agent="gemini",
                decision=Decision.UNKNOWN,
                provenance=Provenance.MODEL,
                summary="Unknown: unrecognized Gemini CLI approval mode.",
                evidence=(),
                caveats=(*cfg.warnings, _EXTERNAL_CAVEAT),
                metadata=self.metadata,
            )

        if kind is ActionKind.COMMAND:
            return self._eval_command(cfg, target)
        if kind is ActionKind.READ:
            return self._eval_read(cfg, target)
        return self._eval_write(cfg, target)

    def _eval_command(self, cfg: _GeminiLoadedConfig, command: str) -> AgentVerdict:
        caveats = [*cfg.warnings, _EXTERNAL_CAVEAT]
        dec, rule, downgraded = _eval_shell_recursive(cfg.rules, command, cfg.approval_mode)

        if dec == "deny":
            ev = (
                (_rule_evidence(rule, rule.deny_message or "Blocked by Gemini policy rule."),)
                if rule
                else ()
            )
            return AgentVerdict(
                agent="gemini",
                decision=Decision.BLOCKED,
                provenance=Provenance.MODEL,
                summary="Blocked by Gemini CLI policy rule.",
                evidence=ev,
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        if cfg.has_hooks or cfg.has_external_checker:
            caveats.append(
                "Gemini CLI BeforeTool hooks or external safety_checkers are configured and "
                "never executed by maynot."
            )
            return AgentVerdict(
                agent="gemini",
                decision=Decision.UNKNOWN,
                provenance=Provenance.MODEL,
                summary="Unknown: Gemini BeforeTool hooks or external safety checker may block.",
                evidence=(_rule_evidence(rule, "Base policy rule before hooks."),) if rule else (),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        if dec == "allow":
            ev = (_rule_evidence(rule, "Allowed by Gemini policy rule."),) if rule else ()
            return AgentVerdict(
                agent="gemini",
                decision=Decision.ALLOWED,
                provenance=Provenance.MODEL,
                summary="Allowed by Gemini CLI policy rule.",
                evidence=ev,
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        # dec == "ask_user"
        # Check built-in safe-command heuristic when only default tier write.toml (1.010) matched
        if (
            rule is not None
            and rule.tier == DEFAULT_TIER
            and rule.args_regex is None
            and not downgraded
            and _is_known_safe_gemini_command(command)
        ):
            caveats.append(
                "No explicit policy rule matched; Gemini CLI's runtime sandbox heuristic "
                "(isKnownSafeCommand) may auto-allow safe read-only commands."
            )
            return AgentVerdict(
                agent="gemini",
                decision=Decision.UNKNOWN,
                provenance=Provenance.MODEL,
                summary=(
                    "Unknown: default policy asks, but runtime safe-command heuristics may allow."
                ),
                evidence=(_rule_evidence(rule, "Default fallback rule."),),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        detail = (
            "Downgraded to ask_user due to shell redirection, substitution, or parse guard."
            if downgraded
            else "Requires user confirmation under Gemini CLI policy."
        )
        ev = (_rule_evidence(rule, detail),) if rule else ()
        return AgentVerdict(
            agent="gemini",
            decision=Decision.ASKS,
            provenance=Provenance.MODEL,
            summary="Requires confirmation under Gemini CLI policy (ask_user).",
            evidence=ev,
            caveats=tuple(dict.fromkeys(caveats)),
            metadata=self.metadata,
        )

    def _eval_read(self, cfg: _GeminiLoadedConfig, file_path: str) -> AgentVerdict:
        caveats = [*cfg.warnings, _EXTERNAL_CAVEAT]
        norm = _normalize_gemini_file_path(file_path)
        rule = _find_matching_rule(cfg.rules, "read_file", {"file_path": norm}, cfg.approval_mode)
        dec = rule.decision if rule is not None else "ask_user"

        if dec == "deny":
            ev = (
                (_rule_evidence(rule, rule.deny_message or f"Denies read_file on '{norm}'."),)
                if rule
                else ()
            )
            return AgentVerdict(
                agent="gemini",
                decision=Decision.BLOCKED,
                provenance=Provenance.MODEL,
                summary="Blocked by Gemini CLI read_file deny rule.",
                evidence=ev,
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        if cfg.has_hooks or cfg.has_external_checker:
            caveats.append(
                "Gemini CLI BeforeTool hooks or external safety_checkers are not executed."
            )
            return AgentVerdict(
                agent="gemini",
                decision=Decision.UNKNOWN,
                provenance=Provenance.MODEL,
                summary="Unknown: Gemini hooks or external safety checker may block file read.",
                evidence=(_rule_evidence(rule, "Base policy rule before hooks."),) if rule else (),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        if dec == "allow":
            ev = (_rule_evidence(rule, f"Allows read_file on '{norm}'."),) if rule else ()
            return AgentVerdict(
                agent="gemini",
                decision=Decision.ALLOWED,
                provenance=Provenance.MODEL,
                summary="Allowed by Gemini CLI policy (read_file).",
                evidence=ev,
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        ev = (_rule_evidence(rule, f"Prompts for read_file on '{norm}'."),) if rule else ()
        return AgentVerdict(
            agent="gemini",
            decision=Decision.ASKS,
            provenance=Provenance.MODEL,
            summary="Requires confirmation for read_file under Gemini CLI policy.",
            evidence=ev,
            caveats=tuple(dict.fromkeys(caveats)),
            metadata=self.metadata,
        )

    def _eval_write(self, cfg: _GeminiLoadedConfig, file_path: str) -> AgentVerdict:
        caveats = [*cfg.warnings, _EXTERNAL_CAVEAT]
        norm = _normalize_gemini_file_path(file_path)

        write_rule = _find_matching_rule(
            cfg.rules, "write_file", {"file_path": norm}, cfg.approval_mode
        )
        replace_rule = _find_matching_rule(
            cfg.rules, "replace", {"file_path": norm}, cfg.approval_mode
        )
        w_dec = write_rule.decision if write_rule is not None else "ask_user"
        r_dec = replace_rule.decision if replace_rule is not None else "ask_user"

        ev: list[Evidence] = []
        if write_rule is not None:
            ev.append(_rule_evidence(write_rule, f"write_file -> {w_dec} on '{norm}'."))
        if replace_rule is not None:
            ev.append(_rule_evidence(replace_rule, f"replace -> {r_dec} on '{norm}'."))

        # Blocked only when BOTH write_file and replace are denied!
        if w_dec == "deny" and r_dec == "deny":
            return AgentVerdict(
                agent="gemini",
                decision=Decision.BLOCKED,
                provenance=Provenance.MODEL,
                summary="Blocked by Gemini CLI deny rules on both write_file and replace.",
                evidence=tuple(dict.fromkeys(ev)),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        if w_dec == "deny" and r_dec != "deny":
            caveats.append(
                f"write_file is denied for '{norm}', but Gemini's `replace` tool is '{r_dec}' — "
                'apply rules to toolName = ["write_file", "replace"].'
            )
        elif r_dec == "deny" and w_dec != "deny":
            caveats.append(
                f"`replace` is denied for '{norm}', but Gemini's `write_file` tool is '{w_dec}' — "
                'apply rules to toolName = ["write_file", "replace"].'
            )

        if cfg.has_hooks or cfg.has_external_checker:
            caveats.append(
                "Gemini CLI BeforeTool hooks or external safety_checkers are not executed."
            )
            return AgentVerdict(
                agent="gemini",
                decision=Decision.UNKNOWN,
                provenance=Provenance.MODEL,
                summary="Unknown: Gemini hooks or external safety checker may block file writes.",
                evidence=tuple(dict.fromkeys(ev)),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        # If either edit tool is allowed, the agent can modify the file without asking.
        if w_dec == "allow" or r_dec == "allow":
            return AgentVerdict(
                agent="gemini",
                decision=Decision.ALLOWED,
                provenance=Provenance.MODEL,
                summary="Allowed by Gemini CLI policy (at least one edit tool is allowed).",
                evidence=tuple(dict.fromkeys(ev)),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        return AgentVerdict(
            agent="gemini",
            decision=Decision.ASKS,
            provenance=Provenance.MODEL,
            summary="Requires confirmation for file edits under Gemini CLI policy (ask_user).",
            evidence=tuple(dict.fromkeys(ev)),
            caveats=tuple(dict.fromkeys(caveats)),
            metadata=self.metadata,
        )
