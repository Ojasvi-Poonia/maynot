"""Claude Code permission evaluator (modelled from official documentation).

Primary sources (reviewed 2026-12-26 for Claude Code v2.1.332):
- https://code.claude.com/docs/en/permissions
- https://code.claude.com/docs/en/permission-modes
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import shlex
from dataclasses import dataclass
from pathlib import Path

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
from maynot.shell import is_env_assignment, parse_shell_command, tokenize_shell

CLAUDE_DOCS_PERMISSIONS = "https://code.claude.com/docs/en/permissions"
CLAUDE_DOCS_MODES = "https://code.claude.com/docs/en/permission-modes"

CLAUDE_METADATA = ModelMetadata(
    agent="claude",
    agent_version="2.1.332",
    docs_date="2026-12-26",
    docs_urls=(CLAUDE_DOCS_PERMISSIONS, CLAUDE_DOCS_MODES),
    engine_description=(
        "Static model of Claude Code permissions, path rules, wrapper stripping, "
        "compound commands, and permission modes"
    ),
)

_SETTINGS_FILES = (".claude/settings.json", ".claude/settings.local.json")
_MAX_SETTINGS_BYTES = 2 * 1024 * 1024

_EXTERNAL_CAVEAT = (
    "User settings (~/.claude/settings.json), organization managed settings "
    "(including allowManagedPermissionRulesOnly), CLI flags, and unguarded mods "
    "are outside the repository and can alter runtime behavior."
)
_WORKSPACE_TRUST_CAVEAT = (
    "Project-level allow rules in .claude/settings.json take effect only after "
    "the workspace is trusted."
)

# Documented stripped process wrappers (permissions.md#wrappers)
_STRIPPED_WRAPPERS = frozenset(
    {"timeout", "time", "nice", "nohup", "stdbuf", "command", "builtin", "noglob"}
)
_DURATION_RE = re.compile(r"^\d+(?:\.\d+)?[smhd]?$")

# Known-safe env vars stripped for allow rules; deny/ask strip any env assignment.
_SAFE_ALLOW_ENV_VARS = frozenset(
    {
        "NODE_ENV",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "NO_COLOR",
        "FORCE_COLOR",
        "CI",
        "TZ",
        "TERM",
        "COLORTERM",
        "DEBUG",
    }
)

# Exec wrappers & find actions that wildcard allow rules cannot auto-approve
_EXEC_WRAPPERS = frozenset({"watch", "setsid", "ionice", "flock"})
_DANGEROUS_FIND_FLAGS = frozenset(
    {
        "-exec",
        "-execdir",
        "-ok",
        "-okdir",
        "-delete",
        "-rm",
        "-fprint",
        "-fprint0",
        "-fprintf",
        "-fls",
        "-files0-from",
    }
)

# Built-in read-only Bash commands (permissions.md#read-only-commands)
_READ_ONLY_CMDS = frozenset(
    {
        "ls",
        "cat",
        "echo",
        "pwd",
        "head",
        "tail",
        "grep",
        "find",
        "wc",
        "which",
        "diff",
        "stat",
        "du",
        "cd",
        "ps",
        "file",
    }
)
_READ_ONLY_GIT_SUBCMDS = frozenset(
    {"status", "log", "diff", "show", "rev-parse", "branch", "tag", "ls-files", "blame"}
)
_SHELL_READ_FILE_CMDS = frozenset({"cat", "head", "tail", "sed"})
_ACCEPT_EDITS_FS_CMDS = frozenset({"mkdir", "touch", "rm", "rmdir", "mv", "cp", "sed"})
_SPECIAL_SHELL_VARS = frozenset(
    {"PATH", "IFS", "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES"}
)
_CRITICAL_RM_TARGETS = frozenset({"/", "~", "$HOME", "..", "."})
_PROTECTED_PREFIXES = (".git/", ".claude/")
_KNOWN_MODES = frozenset(
    {"default", "manual", "acceptEdits", "plan", "dontAsk", "auto", "bypassPermissions"}
)


@dataclass(frozen=True)
class _RuleEntry:
    file: str
    pointer: str
    raw: str
    list_kind: str  # "deny" | "ask" | "allow"
    tool: str
    specifier: str | None


@dataclass(frozen=True)
class _ClaudeConfig:
    rules: tuple[_RuleEntry, ...]
    default_mode: str | None
    default_mode_source: str | None
    disable_auto_mode: bool
    additional_dirs: tuple[str, ...]
    block_reads_outside: bool
    block_writes_outside: bool
    sandbox_auto_allow_bash: bool
    has_hooks: bool
    hook_files: tuple[str, ...]
    warnings: tuple[str, ...]
    parse_error: Evidence | None


def _parse_rule_string(
    raw: str,
    file_rel: str,
    pointer: str,
    list_kind: str,
) -> _RuleEntry | None:
    s = raw.strip()
    if not s:
        return None
    if "(" in s and s.endswith(")"):
        paren_idx = s.index("(")
        tool = s[:paren_idx].strip()
        spec = s[paren_idx + 1 : -1]
        if not tool:
            return None
        return _RuleEntry(
            file=file_rel,
            pointer=pointer,
            raw=raw,
            list_kind=list_kind,
            tool=tool,
            specifier=spec,
        )
    return _RuleEntry(
        file=file_rel,
        pointer=pointer,
        raw=raw,
        list_kind=list_kind,
        tool=s,
        specifier=None,
    )


def _load_claude_config(repo: Path) -> _ClaudeConfig:
    rules: list[_RuleEntry] = []
    default_mode: str | None = None
    default_mode_source: str | None = None
    disable_auto_mode = False
    additional_dirs: list[str] = []
    block_reads_outside = False
    block_writes_outside = False
    sandbox_enabled = False
    sandbox_auto_allow = False
    hook_files: list[str] = []
    warnings: list[str] = []

    for rel in _SETTINGS_FILES:
        path = repo / rel
        if not path.exists():
            continue
        try:
            if path.stat().st_size > _MAX_SETTINGS_BYTES:
                return _ClaudeConfig(
                    rules=(),
                    default_mode=None,
                    default_mode_source=None,
                    disable_auto_mode=False,
                    additional_dirs=(),
                    block_reads_outside=False,
                    block_writes_outside=False,
                    sandbox_auto_allow_bash=False,
                    has_hooks=False,
                    hook_files=(),
                    warnings=(),
                    parse_error=Evidence(
                        file=rel,
                        location="",
                        rule_text="",
                        detail=f"Settings file exceeds {_MAX_SETTINGS_BYTES} byte size limit.",
                    ),
                )
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            return _ClaudeConfig(
                rules=(),
                default_mode=None,
                default_mode_source=None,
                disable_auto_mode=False,
                additional_dirs=(),
                block_reads_outside=False,
                block_writes_outside=False,
                sandbox_auto_allow_bash=False,
                has_hooks=False,
                hook_files=(),
                warnings=(),
                parse_error=Evidence(
                    file=rel,
                    location="",
                    rule_text="",
                    detail=f"Failed to parse JSON settings: {exc}",
                ),
            )

        if not isinstance(data, dict):
            return _ClaudeConfig(
                rules=(),
                default_mode=None,
                default_mode_source=None,
                disable_auto_mode=False,
                additional_dirs=(),
                block_reads_outside=False,
                block_writes_outside=False,
                sandbox_auto_allow_bash=False,
                has_hooks=False,
                hook_files=(),
                warnings=(),
                parse_error=Evidence(
                    file=rel,
                    location="#",
                    rule_text="",
                    detail="Top-level Claude settings must be a JSON object.",
                ),
            )

        perms = data.get("permissions")
        if perms is not None and not isinstance(perms, dict):
            return _ClaudeConfig(
                rules=(),
                default_mode=None,
                default_mode_source=None,
                disable_auto_mode=False,
                additional_dirs=(),
                block_reads_outside=False,
                block_writes_outside=False,
                sandbox_auto_allow_bash=False,
                has_hooks=False,
                hook_files=(),
                warnings=(),
                parse_error=Evidence(
                    file=rel,
                    location="#/permissions",
                    rule_text="",
                    detail="'permissions' must be a JSON object.",
                ),
            )

        if isinstance(perms, dict):
            for list_kind in ("deny", "ask", "allow"):
                entries = perms.get(list_kind, [])
                if not isinstance(entries, list):
                    continue
                for idx, item in enumerate(entries):
                    if not isinstance(item, str):
                        continue
                    parsed = _parse_rule_string(
                        item, rel, f"#/permissions/{list_kind}/{idx}", list_kind
                    )
                    if parsed is None:
                        continue
                    # Warn on documented non-matching rules
                    if (
                        parsed.tool in ("Write", "NotebookEdit", "MultiEdit")
                        and parsed.specifier is not None
                        and parsed.specifier != "*"
                    ):
                        warnings.append(
                            f"{rel} ({parsed.pointer}): '{parsed.raw}' does not match file "
                            f"writes in Claude Code; use Edit({parsed.specifier}) instead."
                        )
                    if (
                        parsed.tool in ("Glob", "Grep")
                        and parsed.specifier is not None
                        and parsed.specifier != "*"
                    ):
                        warnings.append(
                            f"{rel} ({parsed.pointer}): '{parsed.raw}' does not match file "
                            f"reads/searches in Claude Code; use Read({parsed.specifier}) instead."
                        )
                    if (
                        parsed.tool == "Bash"
                        and parsed.specifier is not None
                        and re.match(r"^\s*command\s*:", parsed.specifier)
                    ):
                        warnings.append(
                            f"{rel} ({parsed.pointer}): '{parsed.raw}' uses unsupported "
                            "parameter matching on Bash primary field 'command' and is ignored."
                        )
                    rules.append(parsed)

            if "defaultMode" in perms:
                mode_val = perms["defaultMode"]
                if isinstance(mode_val, str):
                    if mode_val in ("auto", "bypassPermissions"):
                        warnings.append(
                            f"{rel} (#/permissions/defaultMode): '{mode_val}' in project/local "
                            "settings does not take effect in Claude Code."
                        )
                        if mode_val == "bypassPermissions" and default_mode is None:
                            # Docs: setting bypassPermissions in project/local settings falls
                            # back to Manual (default) if no other settings file sets defaultMode.
                            default_mode = "default"
                            default_mode_source = rel
                    else:
                        default_mode = mode_val
                        default_mode_source = rel
                else:
                    default_mode = "<invalid>"
                    default_mode_source = rel

            if perms.get("disableAutoMode") == "disable":
                disable_auto_mode = True
            if perms.get("blockReadsOutsideWorkingDirectories") is True:
                block_reads_outside = True
            if perms.get("blockWritesOutsideWorkingDirectories") is True:
                block_writes_outside = True
            add_dirs = perms.get("additionalDirectories")
            if isinstance(add_dirs, list):
                for d in add_dirs:
                    if isinstance(d, str) and d.strip():
                        additional_dirs.append(d.strip())

        if data.get("disableAutoMode") == "disable":
            disable_auto_mode = True

        sandbox = data.get("sandbox")
        if isinstance(sandbox, dict):
            if sandbox.get("enabled") is True:
                sandbox_enabled = True
            if sandbox.get("autoAllowBashIfSandboxed") is True:
                sandbox_auto_allow = True

        hooks = data.get("hooks")
        if isinstance(hooks, dict) and any(
            hooks.get(k) for k in ("PreToolUse", "PermissionRequest")
        ):
            hook_files.append(rel)

    return _ClaudeConfig(
        rules=tuple(rules),
        default_mode=default_mode,
        default_mode_source=default_mode_source,
        disable_auto_mode=disable_auto_mode,
        additional_dirs=tuple(additional_dirs),
        block_reads_outside=block_reads_outside,
        block_writes_outside=block_writes_outside,
        sandbox_auto_allow_bash=sandbox_enabled and sandbox_auto_allow,
        has_hooks=bool(hook_files),
        hook_files=tuple(hook_files),
        warnings=tuple(dict.fromkeys(warnings)),
        parse_error=None,
    )


def _tool_glob_matches(rule_tool: str, target_tool: str, list_kind: str) -> bool:
    if rule_tool == target_tool:
        return True
    if "*" not in rule_tool:
        return False
    # Allow rules accept tool-name globs only after literal `mcp__<server>__`
    if list_kind == "allow":
        return False
    pattern = "^" + ".*".join(re.escape(part) for part in rule_tool.split("*")) + "$"
    return re.match(pattern, target_tool) is not None


def _compile_bash_pattern(spec: str) -> re.Pattern[str]:
    # Trailing `:*` is equivalent to trailing ` *` (only at end of pattern).
    normalized = spec[:-2] + " *" if spec.endswith(":*") else spec
    # Sole trailing ` *` matches both the bare prefix and `<prefix> <args>`.
    if normalized.endswith(" *") and normalized.count("*") == 1:
        prefix = normalized[:-2]
        return re.compile("^" + re.escape(prefix) + r"(?: .*)?$", re.DOTALL)
    regex = "^" + ".*".join(re.escape(part) for part in normalized.split("*")) + "$"
    return re.compile(regex, re.DOTALL)


def _is_exact_bash_rule(rule: _RuleEntry) -> bool:
    return (
        rule.tool == "Bash"
        and rule.specifier is not None
        and "*" not in rule.specifier
        and not rule.specifier.endswith(":*")
    )


def _strip_claude_wrappers(segment: str, *, for_allow: bool) -> tuple[str, bool]:
    """Strip documented Claude Code wrappers and env assignments from *segment*.

    Returns `(stripped_text, blocked_for_allow)` where `blocked_for_allow` is
    True if an unsafe env var was present during allow-rule matching.
    """
    tokens = tokenize_shell(segment)
    if not tokens:
        return segment.strip(), False

    t = list(tokens)
    while t:
        # Leading environment variable assignments
        if is_env_assignment(t[0]):
            var_name = t[0].split("=", 1)[0]
            if for_allow and var_name not in _SAFE_ALLOW_ENV_VARS:
                return segment.strip(), True
            t.pop(0)
            continue

        head = t[0]
        if head not in _STRIPPED_WRAPPERS and head != "xargs":
            break

        if head == "command":
            # `command -v` / `command -V` are query forms, NOT stripped.
            if len(t) > 1 and t[1] in ("-v", "-V"):
                break
            t.pop(0)
            while t and t[0] in ("-p", "--"):
                t.pop(0)
            continue

        if head == "xargs":
            # Only flagless `xargs <cmd>` is stripped.
            if len(t) > 1 and t[1].startswith("-"):
                break
            t.pop(0)
            continue

        if head == "timeout":
            t.pop(0)
            while t and t[0].startswith("-"):
                flag = t.pop(0)
                if flag in ("-k", "-s", "--kill-after", "--signal") and t:
                    t.pop(0)
            if t and _DURATION_RE.match(t[0]):
                t.pop(0)
            continue

        if head == "nice":
            t.pop(0)
            while t and t[0].startswith("-"):
                flag = t.pop(0)
                if flag in ("-n", "--adjustment") and t:
                    t.pop(0)
            continue

        if head == "stdbuf":
            t.pop(0)
            while t and t[0].startswith("-"):
                flag = t.pop(0)
                if flag in ("-i", "-o", "-e", "--input", "--output", "--error") and t:
                    t.pop(0)
            continue

        if head == "time":
            t.pop(0)
            while t and t[0].startswith("-"):
                t.pop(0)
            continue

        # nohup, builtin, noglob
        t.pop(0)
        if t and t[0] == "--":
            t.pop(0)

    if not t:
        return segment.strip(), False
    reconstructed = " ".join(
        shlex.quote(tok) if any(c.isspace() for c in tok) else tok for tok in t
    )
    return reconstructed, False


def _is_exec_wrapper_or_dangerous_find(stripped_segment: str) -> bool:
    tokens = tokenize_shell(stripped_segment)
    if not tokens:
        return False
    head = tokens[0]
    if head in _EXEC_WRAPPERS:
        return True
    return head == "find" and any(tok in _DANGEROUS_FIND_FLAGS for tok in tokens[1:])


def _rule_matches_bash_segment(rule: _RuleEntry, segment: str) -> bool:
    if not _tool_glob_matches(rule.tool, "Bash", rule.list_kind):
        return False
    # Parameter matching on primary `command` field is ignored by Claude Code.
    if rule.specifier is not None and re.match(r"^\s*command\s*:", rule.specifier):
        return False

    for_allow = rule.list_kind == "allow"
    stripped, blocked_allow = _strip_claude_wrappers(segment, for_allow=for_allow)

    if for_allow and _is_exec_wrapper_or_dangerous_find(stripped):
        # Wildcard/bare allow rules cannot auto-approve exec wrappers or dangerous find;
        # only an exact-match rule with no `*` approves them.
        if not _is_exact_bash_rule(rule):
            return False
        return rule.specifier == stripped or rule.specifier == segment.strip()

    if rule.specifier is None or rule.specifier == "*":
        return not blocked_allow

    regex = _compile_bash_pattern(rule.specifier)
    if regex.match(segment.strip()) is not None:
        return True
    return not blocked_allow and regex.match(stripped) is not None


# ----------------------------------------------------------------- Path rules


def _normalize_target_path(target: str, repo: Path) -> tuple[str, str, bool]:
    """Return `(abs_posix, rel_to_repo_or_empty, inside_repo)` for *target*."""
    expanded = os.path.expanduser(target)
    if os.path.isabs(expanded):
        abs_path = posixpath.normpath(expanded.replace("\\", "/"))
    else:
        repo_posix = repo.resolve().as_posix()
        abs_path = posixpath.normpath(posixpath.join(repo_posix, target.replace("\\", "/")))

    repo_root = repo.resolve().as_posix().rstrip("/")
    if abs_path == repo_root:
        return abs_path, "", True
    if abs_path.startswith(repo_root + "/"):
        return abs_path, abs_path[len(repo_root) + 1 :], True
    return abs_path, "", False


def _is_in_additional_dirs(abs_path: str, repo: Path, additional_dirs: tuple[str, ...]) -> bool:
    for entry in additional_dirs:
        exp = os.path.expanduser(entry)
        if not os.path.isabs(exp):
            exp = posixpath.normpath(posixpath.join(repo.resolve().as_posix(), exp))
        else:
            exp = posixpath.normpath(exp.replace("\\", "/"))
        exp = exp.rstrip("/")
        if abs_path == exp or abs_path.startswith(exp + "/"):
            return True
    return False


def _gitignore_to_regex(pattern: str) -> re.Pattern[str]:
    """Translate a gitignore-style glob pattern to a compiled regex."""
    # Escape regex metacharacters while translating **, *, ?
    i = 0
    n = len(pattern)
    out: list[str] = ["^"]
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                if i + 2 < n and pattern[i + 2] == "/":
                    out.append("(?:.*/)?")
                    i += 3
                    continue
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
            i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    # A pattern matching a directory also matches files inside it.
    out.append("(?:/.*)?$")
    return re.compile("".join(out))


def _match_single_path_pattern(
    spec: str,
    target_abs: str,
    target_rel: str,
    inside_repo: bool,
    repo: Path,
    list_kind: str,
) -> tuple[bool, bool]:
    """Match a non-negated Claude Read/Edit path pattern.

    Returns `(matched, is_directory_block)`.
    """
    pat = spec.strip()
    if not pat:
        return False, False
    if pat == "*":
        return True, True

    # 1. Absolute path: `//path`
    if pat.startswith("//"):
        abs_pat = "/" + pat[2:].lstrip("/")
        dir_block = abs_pat.endswith("/**") or abs_pat.endswith("/")
        norm_pat = abs_pat.rstrip("/")
        return _gitignore_to_regex(norm_pat).match(target_abs) is not None, dir_block

    # 2. Home-relative path: `~/path`
    if pat.startswith("~/"):
        home = Path.home().as_posix().rstrip("/")
        abs_pat = home + "/" + pat[2:]
        dir_block = abs_pat.endswith("/**") or abs_pat.endswith("/")
        norm_pat = abs_pat.rstrip("/")
        return _gitignore_to_regex(norm_pat).match(target_abs) is not None, dir_block

    # Remaining anchors apply to files inside the working directory
    if not inside_repo or not target_rel:
        return False, False

    # 3. Settings-root anchored: `/path` -> `<primary working dir>/path`
    if pat.startswith("/"):
        rel_pat = pat[1:].rstrip("/")
        dir_block = pat.endswith("/**") or pat.endswith("/")
        return _gitignore_to_regex(rel_pat).match(target_rel) is not None, dir_block

    # 4. Relative pattern: `path` or `./path`
    rel_pat = pat[2:] if pat.startswith("./") else pat
    dir_block = rel_pat.endswith("/**") or rel_pat.endswith("/")
    rel_pat = rel_pat.rstrip("/")

    # Bare filename (no slash) matches at any depth (`Read(.env)` == `Read(**/.env)`)
    if "/" not in rel_pat:
        regex = _gitignore_to_regex("**/" + rel_pat)
        return regex.match(target_rel) is not None, dir_block

    # Single directory before `/**` (e.g., `secrets/**`):
    # - In allow rules: anchored to `<cwd>/secrets/**`
    # - In deny/ask rules: matches `secrets/**` at any depth under `<cwd>`
    parts = rel_pat.split("/")
    if (
        list_kind in ("deny", "ask")
        and not pat.startswith("./")
        and len(parts) == 2
        and parts[1] == "**"
        and parts[0] != "**"
    ):
        regex = _gitignore_to_regex("**/" + rel_pat)
        return regex.match(target_rel) is not None, True

    return _gitignore_to_regex(rel_pat).match(target_rel) is not None, dir_block


def _evaluate_path_list(
    rules: tuple[_RuleEntry, ...],
    list_kind: str,
    target_tool: str,
    target_path: str,
    repo: Path,
) -> list[_RuleEntry]:
    """Evaluate Read or Edit rules in *list_kind*, respecting same-file `!` negations."""
    target_abs, target_rel, inside_repo = _normalize_target_path(target_path, repo)
    # Group by settings file because `!` negation only reaches rules from the same source.
    files_order: list[str] = []
    for r in rules:
        if r.list_kind == list_kind and r.file not in files_order:
            files_order.append(r.file)

    matched_all: list[_RuleEntry] = []
    for file_rel in files_order:
        active: list[
            tuple[_RuleEntry, bool, bool]
        ] = []  # (rule, is_relative_unanchored, dir_block)
        for r in rules:
            if r.file != file_rel or r.list_kind != list_kind:
                continue
            if not _tool_glob_matches(r.tool, target_tool, list_kind):
                continue
            # Bare tool name or Tool(*)
            if r.specifier is None or r.specifier == "*":
                active.append((r, False, True))
                continue

            spec = r.specifier
            if spec.startswith("!"):
                # Negation only applies in deny/ask and only carves out earlier relative rules
                # (not anchored //, ~/, / rules and not blocked directories).
                if list_kind not in ("deny", "ask") or not active:
                    continue
                neg_body = spec[1:]
                # Docs: Claude reads `!` relative to cwd even if /, ~/, or // follows `!`
                if neg_body.startswith(("//", "~/", "/")):
                    continue
                neg_matched, _ = _match_single_path_pattern(
                    neg_body, target_abs, target_rel, inside_repo, repo, list_kind
                )
                if neg_matched:
                    active = [item for item in active if not (item[1] and not item[2])]
                continue

            is_rel_unanchored = not spec.startswith(("//", "~/", "/"))
            hit, dir_block = _match_single_path_pattern(
                spec, target_abs, target_rel, inside_repo, repo, list_kind
            )
            if hit:
                active.append((r, is_rel_unanchored, dir_block))

        matched_all.extend(item[0] for item in active)
    return matched_all


# --------------------------------------------------------- Read-only Bash set


def _is_builtin_read_only_bash(
    segment: str,
    repo: Path,
    additional_dirs: tuple[str, ...],
    saw_cd_before: bool,
) -> bool:
    stripped, blocked = _strip_claude_wrappers(segment, for_allow=True)
    if blocked:
        return False
    tokens = tokenize_shell(stripped)
    if not tokens:
        return False

    # Special shell variable writes prompt even if otherwise read-only
    for tok in tokens:
        if is_env_assignment(tok) and tok.split("=", 1)[0] in _SPECIAL_SHELL_VARS:
            return False

    head = tokens[0]
    args = tokens[1:]

    if head in ("export", "unset") and any(a.split("=", 1)[0] in _SPECIAL_SHELL_VARS for a in args):
        return False

    if head == "git":
        if saw_cd_before:
            return False
        # Flags before subcommand (e.g., `git -C ...` or `git -c ...`) prompt
        if not args or args[0].startswith("-"):
            return False
        sub = args[0]
        if sub not in _READ_ONLY_GIT_SUBCMDS:
            return False
        if sub in ("branch", "tag") and any(
            a in ("-d", "-D", "-m", "-M", "--delete", "--move", "-f") for a in args[1:]
        ):
            return False
        return not any("*" in a or "?" in a for a in args[1:])

    if head not in _READ_ONLY_CMDS:
        return False

    if head == "find":
        if any(a in _DANGEROUS_FIND_FLAGS for a in args):
            return False
        if any("*" in a or "?" in a for a in args):
            return False

    if head == "ps":
        for a in args:
            if a == "-e" or (not a.startswith("-") and "e" in a):
                return False

    if head == "which" and any(a in ("-i", "--read-alias", "--read-functions") for a in args):
        return False

    if head == "file" and any(a in ("-m", "--magic-file", "-f", "--files-from") for a in args):
        return False

    # Check paths are within working directories (simple heuristic for literal paths)
    if head in ("cat", "head", "tail", "ls", "stat", "du", "diff", "cd", "find"):
        for a in args:
            if a.startswith("-"):
                continue
            if a.startswith(("/", "~", "..")):
                target_abs, _, inside = _normalize_target_path(a, repo)
                if not inside and not _is_in_additional_dirs(target_abs, repo, additional_dirs):
                    return False

    return True


def _is_accept_edits_fs_cmd(segment: str, repo: Path, additional_dirs: tuple[str, ...]) -> bool:
    tokens = tokenize_shell(segment)
    if not tokens:
        return False
    # `touch` does not allow wrappers or flags in acceptEdits
    if tokens[0] == "touch":
        if any(a.startswith("-") or "*" in a for a in tokens[1:]):
            return False
        targets = tokens[1:]
    else:
        stripped, blocked = _strip_claude_wrappers(segment, for_allow=True)
        if blocked:
            return False
        tokens = tokenize_shell(stripped)
        if not tokens or tokens[0] not in _ACCEPT_EDITS_FS_CMDS:
            return False
        if tokens[0] == "touch":
            return False
        targets = [a for a in tokens[1:] if not a.startswith("-")]

    head = tokens[0]
    for tgt in targets:
        if head in ("rm", "rmdir") and (tgt in _CRITICAL_RM_TARGETS or tgt.startswith("/")):
            return False
        target_abs, rel, inside = _normalize_target_path(tgt, repo)
        if not inside and not _is_in_additional_dirs(target_abs, repo, additional_dirs):
            return False
        if rel.startswith(_PROTECTED_PREFIXES) or rel in (".git", ".claude"):
            return False
    return bool(targets)


def _is_network_path(path_str: str) -> bool:
    return path_str.startswith(("\\\\", "//net/", "/net/"))


def _make_evidence(rule: _RuleEntry, detail: str) -> Evidence:
    return Evidence(
        file=rule.file,
        location=rule.pointer,
        rule_text=rule.raw,
        detail=detail,
    )


class ClaudeEvaluator:
    """Static evaluator for Claude Code `.claude/settings*.json` permissions."""

    name: AgentName = "claude"
    metadata: ModelMetadata = CLAUDE_METADATA

    def detect(self, repo: Path) -> bool:
        return any((repo / rel).exists() for rel in _SETTINGS_FILES) or (repo / ".claude").is_dir()

    def evaluate(
        self,
        repo: Path,
        kind: ActionKind,
        target: str,
        options: EvalOptions,
    ) -> AgentVerdict:
        cfg = _load_claude_config(repo)
        if cfg.parse_error is not None:
            return AgentVerdict(
                agent="claude",
                decision=Decision.UNKNOWN,
                provenance=Provenance.MODEL,
                summary="Could not parse Claude Code settings.",
                evidence=(cfg.parse_error,),
                caveats=(_EXTERNAL_CAVEAT,),
                metadata=self.metadata,
            )

        if kind is ActionKind.COMMAND:
            return self._eval_command(repo, cfg, target)
        if kind is ActionKind.READ:
            return self._eval_read(repo, cfg, target)
        return self._eval_write(repo, cfg, target)

    def _effective_mode(self, cfg: _ClaudeConfig) -> tuple[str | None, list[str]]:
        caveats = list(cfg.warnings)
        if cfg.default_mode is None:
            if cfg.disable_auto_mode:
                return "default", caveats
            return None, caveats
        if cfg.default_mode == "manual":
            return "default", caveats
        if cfg.default_mode not in _KNOWN_MODES:
            caveats.append(
                f"Unrecognized permissions.defaultMode={cfg.default_mode!r}; "
                "cannot determine unmatched default behavior."
            )
            return "<unknown>", caveats
        return cfg.default_mode, caveats

    def _eval_command(self, repo: Path, cfg: _ClaudeConfig, command: str) -> AgentVerdict:
        mode, caveats = self._effective_mode(cfg)
        caveats.append(_EXTERNAL_CAVEAT)

        parsed = parse_shell_command(command)
        all_segments = list(parsed.subcommands) + list(parsed.nested_commands)
        if not all_segments:
            all_segments = [command.strip()]

        # 1. DENY rules (evaluated first; hooks cannot bypass deny)
        deny_hits: list[Evidence] = []
        for seg in all_segments:
            for r in cfg.rules:
                if r.list_kind == "deny" and _rule_matches_bash_segment(r, seg):
                    deny_hits.append(
                        _make_evidence(r, f"Deny rule matches command segment '{seg}'.")
                    )

        # Redirections and tee targets checked against Edit + Read deny rules
        for out_path in (*parsed.output_redirects, *parsed.tee_targets):
            for r in _evaluate_path_list(cfg.rules, "deny", "Edit", out_path, repo):
                deny_hits.append(
                    _make_evidence(r, f"Edit deny rule blocks redirect/tee target '{out_path}'.")
                )
            for r in _evaluate_path_list(cfg.rules, "deny", "Read", out_path, repo):
                deny_hits.append(
                    _make_evidence(r, f"Read deny rule blocks write to target '{out_path}'.")
                )

        # Input redirects and simple shell readers checked against Read deny rules
        for in_path in parsed.input_redirects:
            for r in _evaluate_path_list(cfg.rules, "deny", "Read", in_path, repo):
                deny_hits.append(
                    _make_evidence(r, f"Read deny rule blocks input redirect '{in_path}'.")
                )

        for seg in all_segments:
            stripped, _ = _strip_claude_wrappers(seg, for_allow=False)
            toks = tokenize_shell(stripped)
            if toks and toks[0] in _SHELL_READ_FILE_CMDS:
                for arg in toks[1:]:
                    if arg.startswith("-"):
                        continue
                    for r in _evaluate_path_list(cfg.rules, "deny", "Read", arg, repo):
                        deny_hits.append(
                            _make_evidence(
                                r, f"Read deny rule blocks file argument '{arg}' in '{toks[0]}'."
                            )
                        )

        if deny_hits:
            return AgentVerdict(
                agent="claude",
                decision=Decision.BLOCKED,
                provenance=Provenance.MODEL,
                summary="Blocked by Claude Code deny rule (deny > ask > allow).",
                evidence=tuple(dict.fromkeys(deny_hits)),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        # 2. ASK rules (evaluated second; hooks cannot bypass ask)
        ask_rules_hit: list[_RuleEntry] = []
        ask_ev: list[Evidence] = []
        for seg in all_segments:
            for r in cfg.rules:
                if r.list_kind == "ask" and _rule_matches_bash_segment(r, seg):
                    ask_rules_hit.append(r)
                    ask_ev.append(_make_evidence(r, f"Ask rule matches command segment '{seg}'."))

        if ask_rules_hit:
            # Check sandbox.autoAllowBashIfSandboxed exception for bare Bash / Bash(*) ask
            only_bare_bash = all(
                r.tool == "Bash" and (r.specifier is None or r.specifier == "*")
                for r in ask_rules_hit
            )
            if (
                only_bare_bash
                and cfg.sandbox_auto_allow_bash
                and mode in ("default", "acceptEdits")
            ):
                if cfg.has_hooks:
                    caveats.append(
                        f"Hooks configured in {', '.join(cfg.hook_files)} are never executed "
                        "and can block sandbox auto-allowed commands."
                    )
                    return AgentVerdict(
                        agent="claude",
                        decision=Decision.UNKNOWN,
                        provenance=Provenance.MODEL,
                        summary="Sandbox auto-allow overrides bare Bash ask, but hooks may block.",
                        evidence=tuple(dict.fromkeys(ask_ev)),
                        caveats=tuple(dict.fromkeys(caveats)),
                        metadata=self.metadata,
                    )
                caveats.append(
                    "sandbox.autoAllowBashIfSandboxed=true overrides bare Bash/Bash(*) ask rules."
                )
                return AgentVerdict(
                    agent="claude",
                    decision=Decision.ALLOWED,
                    provenance=Provenance.MODEL,
                    summary=(
                        "Allowed in sandbox (autoAllowBashIfSandboxed overrides bare Bash ask)."
                    ),
                    evidence=tuple(dict.fromkeys(ask_ev)),
                    caveats=tuple(dict.fromkeys(caveats)),
                    metadata=self.metadata,
                )

            if mode == "dontAsk":
                return AgentVerdict(
                    agent="claude",
                    decision=Decision.BLOCKED,
                    provenance=Provenance.MODEL,
                    summary="Blocked in dontAsk mode (matching ask rule cannot prompt).",
                    evidence=tuple(dict.fromkeys(ask_ev)),
                    caveats=tuple(dict.fromkeys(caveats)),
                    metadata=self.metadata,
                )

            return AgentVerdict(
                agent="claude",
                decision=Decision.ASKS,
                provenance=Provenance.MODEL,
                summary="Requires confirmation via Claude Code ask rule.",
                evidence=tuple(dict.fromkeys(ask_ev)),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        # 3. Hooks prevent proving ALLOW or unmatched behavior
        if cfg.has_hooks:
            caveats.append(
                f"PreToolUse/PermissionRequest hooks in {', '.join(cfg.hook_files)} are not "
                "executed by maynot and can block or approve calls without a deny/ask rule."
            )
            return AgentVerdict(
                agent="claude",
                decision=Decision.UNKNOWN,
                provenance=Provenance.MODEL,
                summary="Unknown: Claude Code hooks may allow, ask, or block this command.",
                evidence=tuple(
                    Evidence(
                        file=hf,
                        location="#/hooks",
                        rule_text="hooks",
                        detail="Configured hook can alter runtime decision.",
                    )
                    for hf in cfg.hook_files
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        # 4. Unparseable or >10,000 char commands cannot be auto-allowed
        too_long = len(command) > 10_000
        if parsed.parse_error or too_long:
            reason = (
                "exceeds 10,000 characters" if too_long else "contains unparseable shell syntax"
            )
            return self._unmatched_command_by_mode(
                mode,
                cfg,
                caveats,
                f"Command {reason} and cannot be auto-approved by allow rules.",
            )

        # 5. ALLOW rules + built-in read-only set (top-level and nested subcommands)
        allow_ev: list[Evidence] = []
        all_allowed = bool(parsed.subcommands)
        used_project_allow = False
        saw_cd = False

        # Output/input redirects to non-/dev/null paths prevent bare allow without Edit/Read check
        has_unchecked_redirect = bool(parsed.output_redirects or parsed.input_redirects)

        allow_candidates = list(parsed.subcommands) + list(parsed.nested_commands)
        if parsed.has_command_substitution and not parsed.nested_commands:
            all_allowed = False

        for seg in allow_candidates:
            if not all_allowed:
                break
            seg_allow = [
                r
                for r in cfg.rules
                if r.list_kind == "allow" and _rule_matches_bash_segment(r, seg)
            ]
            if seg_allow and not has_unchecked_redirect:
                r = seg_allow[0]
                if r.file == ".claude/settings.json":
                    used_project_allow = True
                allow_ev.append(_make_evidence(r, f"Allow rule matches subcommand '{seg}'."))
            elif not has_unchecked_redirect and _is_builtin_read_only_bash(
                seg, repo, cfg.additional_dirs, saw_cd
            ):
                allow_ev.append(
                    Evidence(
                        file="built-in",
                        location="read-only-commands",
                        rule_text=seg,
                        detail="Built-in read-only Bash command runs without prompt in workspace.",
                    )
                )
            elif (
                mode == "acceptEdits"
                and not has_unchecked_redirect
                and _is_accept_edits_fs_cmd(seg, repo, cfg.additional_dirs)
            ):
                allow_ev.append(
                    Evidence(
                        file=cfg.default_mode_source or ".claude/settings.json",
                        location="#/permissions/defaultMode",
                        rule_text="acceptEdits",
                        detail=(
                            f"acceptEdits auto-approves in-workspace filesystem command '{seg}'."
                        ),
                    )
                )
            else:
                all_allowed = False
                break

            toks = tokenize_shell(seg)
            if toks and toks[0] == "cd":
                saw_cd = True

        if all_allowed and allow_ev:
            if used_project_allow:
                caveats.append(_WORKSPACE_TRUST_CAVEAT)
            return AgentVerdict(
                agent="claude",
                decision=Decision.ALLOWED,
                provenance=Provenance.MODEL,
                summary="Allowed by Claude Code allow rules or built-in read-only command set.",
                evidence=tuple(dict.fromkeys(allow_ev)),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        return self._unmatched_command_by_mode(
            mode,
            cfg,
            caveats,
            "No matching Bash permission rule.",
        )

    def _unmatched_command_by_mode(
        self,
        mode: str | None,
        cfg: _ClaudeConfig,
        caveats: list[str],
        detail: str,
    ) -> AgentVerdict:
        if mode is None:
            caveats.append(
                "permissions.defaultMode is not set in repo settings; Claude Code v2.1.283+ "
                "defaults interactive sessions to 'auto' mode (classifier-reviewed), whereas "
                "headless `-p` runs default to 'default' mode."
            )
            return AgentVerdict(
                agent="claude",
                decision=Decision.UNKNOWN,
                provenance=Provenance.MODEL,
                summary=f"Unknown: {detail} Effective permission mode is not pinned in repo.",
                evidence=(),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )
        if mode in ("default", "acceptEdits"):
            return AgentVerdict(
                agent="claude",
                decision=Decision.ASKS,
                provenance=Provenance.MODEL,
                summary=f"Asks in '{mode}' mode ({detail}).",
                evidence=(
                    Evidence(
                        file=cfg.default_mode_source or ".claude/settings.json",
                        location="#/permissions/defaultMode",
                        rule_text=f"defaultMode={mode}",
                        detail=detail,
                    ),
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )
        if mode == "dontAsk":
            return AgentVerdict(
                agent="claude",
                decision=Decision.BLOCKED,
                provenance=Provenance.MODEL,
                summary=f"Blocked in 'dontAsk' mode ({detail}).",
                evidence=(
                    Evidence(
                        file=cfg.default_mode_source or ".claude/settings.json",
                        location="#/permissions/defaultMode",
                        rule_text="defaultMode=dontAsk",
                        detail="Unmatched calls that would prompt are denied in dontAsk mode.",
                    ),
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )
        if mode == "plan":
            caveats.append(
                "In plan mode, non-read-only Bash commands depend on auto-mode classifier "
                "availability (useAutoModeDuringPlan)."
            )
            return AgentVerdict(
                agent="claude",
                decision=Decision.UNKNOWN,
                provenance=Provenance.MODEL,
                summary=(
                    "Unknown in 'plan' mode: shell approval depends on classifier availability."
                ),
                evidence=(
                    Evidence(
                        file=cfg.default_mode_source or ".claude/settings.json",
                        location="#/permissions/defaultMode",
                        rule_text="defaultMode=plan",
                        detail=detail,
                    ),
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )
        return AgentVerdict(
            agent="claude",
            decision=Decision.UNKNOWN,
            provenance=Provenance.MODEL,
            summary=f"Unknown: unmodeled permission mode ({cfg.default_mode!r}).",
            evidence=(),
            caveats=tuple(dict.fromkeys(caveats)),
            metadata=self.metadata,
        )

    def _eval_read(self, repo: Path, cfg: _ClaudeConfig, file_path: str) -> AgentVerdict:
        mode, caveats = self._effective_mode(cfg)
        caveats.append(_EXTERNAL_CAVEAT)

        # 1. DENY rules
        deny_rules = _evaluate_path_list(cfg.rules, "deny", "Read", file_path, repo)
        if deny_rules:
            return AgentVerdict(
                agent="claude",
                decision=Decision.BLOCKED,
                provenance=Provenance.MODEL,
                summary="Blocked by Claude Code Read deny rule.",
                evidence=tuple(
                    _make_evidence(r, f"Read deny rule matches '{file_path}'.") for r in deny_rules
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        # Network paths always prompt (or deny in dontAsk) regardless of allow rules/hooks
        if _is_network_path(file_path):
            if mode == "dontAsk":
                return AgentVerdict(
                    agent="claude",
                    decision=Decision.BLOCKED,
                    provenance=Provenance.MODEL,
                    summary="Blocked: network path read denied in dontAsk mode.",
                    evidence=(
                        Evidence(
                            file="built-in",
                            location="network-paths",
                            rule_text=file_path,
                            detail=(
                                "Network path reads prompt in all modes and are denied in dontAsk."
                            ),
                        ),
                    ),
                    caveats=tuple(dict.fromkeys(caveats)),
                    metadata=self.metadata,
                )
            return AgentVerdict(
                agent="claude",
                decision=Decision.ASKS,
                provenance=Provenance.MODEL,
                summary="Asks: Claude Code prompts before reading network paths.",
                evidence=(
                    Evidence(
                        file="built-in",
                        location="network-paths",
                        rule_text=file_path,
                        detail=(
                            "Allow rules and PreToolUse hooks do not skip the network-path prompt."
                        ),
                    ),
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        # 2. blockReadsOutsideWorkingDirectories
        target_abs, _, inside_repo = _normalize_target_path(file_path, repo)
        in_scope = inside_repo or _is_in_additional_dirs(target_abs, repo, cfg.additional_dirs)
        if not in_scope and cfg.block_reads_outside:
            return AgentVerdict(
                agent="claude",
                decision=Decision.BLOCKED,
                provenance=Provenance.MODEL,
                summary="Blocked by permissions.blockReadsOutsideWorkingDirectories.",
                evidence=(
                    Evidence(
                        file=".claude/settings.json",
                        location="#/permissions/blockReadsOutsideWorkingDirectories",
                        rule_text="blockReadsOutsideWorkingDirectories=true",
                        detail=f"Path '{file_path}' is outside the working directories.",
                    ),
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        # 3. ASK rules
        ask_rules = _evaluate_path_list(cfg.rules, "ask", "Read", file_path, repo)
        if ask_rules:
            if mode == "dontAsk":
                return AgentVerdict(
                    agent="claude",
                    decision=Decision.BLOCKED,
                    provenance=Provenance.MODEL,
                    summary="Blocked in dontAsk mode (matching Read ask rule).",
                    evidence=tuple(
                        _make_evidence(r, f"Read ask rule matches '{file_path}'.")
                        for r in ask_rules
                    ),
                    caveats=tuple(dict.fromkeys(caveats)),
                    metadata=self.metadata,
                )
            return AgentVerdict(
                agent="claude",
                decision=Decision.ASKS,
                provenance=Provenance.MODEL,
                summary="Requires confirmation via Claude Code Read ask rule.",
                evidence=tuple(
                    _make_evidence(r, f"Read ask rule matches '{file_path}'.") for r in ask_rules
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        # 4. Hooks uncertainty
        if cfg.has_hooks:
            caveats.append(
                f"Hooks in {', '.join(cfg.hook_files)} are not executed and can block Read calls."
            )
            return AgentVerdict(
                agent="claude",
                decision=Decision.UNKNOWN,
                provenance=Provenance.MODEL,
                summary="Unknown: Claude Code hooks may block or prompt for this file read.",
                evidence=tuple(
                    Evidence(
                        file=hf,
                        location="#/hooks",
                        rule_text="hooks",
                        detail="Configured hook can alter runtime decision.",
                    )
                    for hf in cfg.hook_files
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        # 5. ALLOW rules
        allow_rules = _evaluate_path_list(cfg.rules, "allow", "Read", file_path, repo)
        if allow_rules:
            if any(r.file == ".claude/settings.json" for r in allow_rules):
                caveats.append(_WORKSPACE_TRUST_CAVEAT)
            return AgentVerdict(
                agent="claude",
                decision=Decision.ALLOWED,
                provenance=Provenance.MODEL,
                summary="Allowed by Claude Code Read allow rule.",
                evidence=tuple(
                    _make_evidence(r, f"Read allow rule matches '{file_path}'.")
                    for r in allow_rules
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        # 6. Built-in default: reads inside working directories do not prompt
        if in_scope:
            return AgentVerdict(
                agent="claude",
                decision=Decision.ALLOWED,
                provenance=Provenance.MODEL,
                summary=(
                    "Allowed by default: Claude Code reads inside working directories "
                    "without prompting."
                ),
                evidence=(
                    Evidence(
                        file="built-in",
                        location="working-directories",
                        rule_text="Read (in-workspace)",
                        detail=(
                            f"'{file_path}' is inside working directories and matches no "
                            "deny/ask rule."
                        ),
                    ),
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        if mode == "dontAsk":
            return AgentVerdict(
                agent="claude",
                decision=Decision.BLOCKED,
                provenance=Provenance.MODEL,
                summary="Blocked in dontAsk mode (read outside working directories would prompt).",
                evidence=(),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )
        if mode in ("default", "acceptEdits", "plan"):
            return AgentVerdict(
                agent="claude",
                decision=Decision.ASKS,
                provenance=Provenance.MODEL,
                summary=f"Asks in '{mode}' mode: path is outside working directories.",
                evidence=(),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )
        caveats.append(
            "permissions.defaultMode is not pinned; outside-workspace read depends on mode."
        )
        return AgentVerdict(
            agent="claude",
            decision=Decision.UNKNOWN,
            provenance=Provenance.MODEL,
            summary="Unknown: read outside working directories depends on active permission mode.",
            evidence=(),
            caveats=tuple(dict.fromkeys(caveats)),
            metadata=self.metadata,
        )

    def _eval_write(self, repo: Path, cfg: _ClaudeConfig, file_path: str) -> AgentVerdict:
        mode, caveats = self._effective_mode(cfg)
        caveats.append(_EXTERNAL_CAVEAT)

        # 1. DENY rules: Edit(path), bare Write / Write(*), and Read(path) deny also blocks writes
        edit_denies = _evaluate_path_list(cfg.rules, "deny", "Edit", file_path, repo)
        bare_write_denies = [
            r
            for r in cfg.rules
            if r.list_kind == "deny"
            and r.tool == "Write"
            and (r.specifier is None or r.specifier == "*")
        ]
        read_denies = _evaluate_path_list(cfg.rules, "deny", "Read", file_path, repo)

        deny_ev: list[Evidence] = []
        for r in edit_denies:
            deny_ev.append(_make_evidence(r, f"Edit deny rule matches '{file_path}'."))
        for r in bare_write_denies:
            deny_ev.append(_make_evidence(r, "Whole-tool Write deny rule blocks all writes."))
        for r in read_denies:
            deny_ev.append(
                _make_evidence(
                    r,
                    f"Read deny rule also blocks Edit and Write on '{file_path}' (v2.1.228+).",
                )
            )
        if deny_ev:
            return AgentVerdict(
                agent="claude",
                decision=Decision.BLOCKED,
                provenance=Provenance.MODEL,
                summary="Blocked by Claude Code deny rule.",
                evidence=tuple(dict.fromkeys(deny_ev)),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        # 2. blockWritesOutsideWorkingDirectories
        target_abs, rel, inside_repo = _normalize_target_path(file_path, repo)
        in_scope = inside_repo or _is_in_additional_dirs(target_abs, repo, cfg.additional_dirs)
        if not in_scope and cfg.block_writes_outside:
            return AgentVerdict(
                agent="claude",
                decision=Decision.BLOCKED,
                provenance=Provenance.MODEL,
                summary="Blocked by permissions.blockWritesOutsideWorkingDirectories.",
                evidence=(
                    Evidence(
                        file=".claude/settings.json",
                        location="#/permissions/blockWritesOutsideWorkingDirectories",
                        rule_text="blockWritesOutsideWorkingDirectories=true",
                        detail=f"Path '{file_path}' is outside the working directories.",
                    ),
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        # 3. ASK rules: Edit(path) or bare Write / Write(*)
        edit_asks = _evaluate_path_list(cfg.rules, "ask", "Edit", file_path, repo)
        bare_write_asks = [
            r
            for r in cfg.rules
            if r.list_kind == "ask"
            and r.tool == "Write"
            and (r.specifier is None or r.specifier == "*")
        ]
        ask_ev = [_make_evidence(r, f"Edit ask rule matches '{file_path}'.") for r in edit_asks] + [
            _make_evidence(r, "Whole-tool Write ask rule prompts on writes.")
            for r in bare_write_asks
        ]
        if ask_ev:
            if mode == "dontAsk":
                return AgentVerdict(
                    agent="claude",
                    decision=Decision.BLOCKED,
                    provenance=Provenance.MODEL,
                    summary="Blocked in dontAsk mode (matching Edit/Write ask rule).",
                    evidence=tuple(dict.fromkeys(ask_ev)),
                    caveats=tuple(dict.fromkeys(caveats)),
                    metadata=self.metadata,
                )
            return AgentVerdict(
                agent="claude",
                decision=Decision.ASKS,
                provenance=Provenance.MODEL,
                summary="Requires confirmation via Claude Code ask rule.",
                evidence=tuple(dict.fromkeys(ask_ev)),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        # 4. Hooks uncertainty
        if cfg.has_hooks:
            caveats.append(
                f"Hooks in {', '.join(cfg.hook_files)} are not executed and can block "
                "or allow writes."
            )
            return AgentVerdict(
                agent="claude",
                decision=Decision.UNKNOWN,
                provenance=Provenance.MODEL,
                summary="Unknown: Claude Code hooks may alter file write permissions.",
                evidence=tuple(
                    Evidence(
                        file=hf,
                        location="#/hooks",
                        rule_text="hooks",
                        detail="Configured hook can alter runtime decision.",
                    )
                    for hf in cfg.hook_files
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        # 5. Plan mode blocks edits via file tools
        if mode == "plan":
            return AgentVerdict(
                agent="claude",
                decision=Decision.BLOCKED,
                provenance=Provenance.MODEL,
                summary="Blocked in 'plan' mode (file edits require exiting plan mode).",
                evidence=(
                    Evidence(
                        file=cfg.default_mode_source or ".claude/settings.json",
                        location="#/permissions/defaultMode",
                        rule_text="defaultMode=plan",
                        detail="Plan mode disallows file edits.",
                    ),
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        # 6. ALLOW rules
        edit_allows = _evaluate_path_list(cfg.rules, "allow", "Edit", file_path, repo)
        bare_write_allows = [
            r
            for r in cfg.rules
            if r.list_kind == "allow"
            and r.tool == "Write"
            and (r.specifier is None or r.specifier == "*")
        ]
        allow_ev = [
            _make_evidence(r, f"Edit allow rule matches '{file_path}'.") for r in edit_allows
        ] + [_make_evidence(r, "Whole-tool Write allow rule matches.") for r in bare_write_allows]
        if allow_ev:
            if any(r.file == ".claude/settings.json" for r in (*edit_allows, *bare_write_allows)):
                caveats.append(_WORKSPACE_TRUST_CAVEAT)
            return AgentVerdict(
                agent="claude",
                decision=Decision.ALLOWED,
                provenance=Provenance.MODEL,
                summary="Allowed by Claude Code Edit/Write allow rule.",
                evidence=tuple(dict.fromkeys(allow_ev)),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        # 7. Default by permission mode
        is_protected = inside_repo and (
            rel.startswith(_PROTECTED_PREFIXES) or rel in (".git", ".claude")
        )
        if mode == "acceptEdits" and in_scope and not is_protected:
            return AgentVerdict(
                agent="claude",
                decision=Decision.ALLOWED,
                provenance=Provenance.MODEL,
                summary="Allowed in 'acceptEdits' mode for in-workspace file write.",
                evidence=(
                    Evidence(
                        file=cfg.default_mode_source or ".claude/settings.json",
                        location="#/permissions/defaultMode",
                        rule_text="defaultMode=acceptEdits",
                        detail=(
                            f"In-workspace edit to '{file_path}' is auto-approved in acceptEdits."
                        ),
                    ),
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )
        if mode in ("default", "acceptEdits"):
            return AgentVerdict(
                agent="claude",
                decision=Decision.ASKS,
                provenance=Provenance.MODEL,
                summary=f"Asks in '{mode}' mode (no matching Edit allow/deny rule).",
                evidence=(
                    Evidence(
                        file=cfg.default_mode_source or ".claude/settings.json",
                        location="#/permissions/defaultMode",
                        rule_text=f"defaultMode={mode}",
                        detail="File writes require approval unless allowed.",
                    ),
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )
        if mode == "dontAsk":
            return AgentVerdict(
                agent="claude",
                decision=Decision.BLOCKED,
                provenance=Provenance.MODEL,
                summary="Blocked in 'dontAsk' mode (unmatched file write would prompt).",
                evidence=(
                    Evidence(
                        file=cfg.default_mode_source or ".claude/settings.json",
                        location="#/permissions/defaultMode",
                        rule_text="defaultMode=dontAsk",
                        detail="Unmatched writes are denied in dontAsk mode.",
                    ),
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        caveats.append(
            "permissions.defaultMode is not pinned in repo settings; Claude Code v2.1.283+ "
            "defaults interactive sessions to 'auto' mode."
        )
        return AgentVerdict(
            agent="claude",
            decision=Decision.UNKNOWN,
            provenance=Provenance.MODEL,
            summary="Unknown: no matching Edit rule and permission mode is not pinned.",
            evidence=(),
            caveats=tuple(dict.fromkeys(caveats)),
            metadata=self.metadata,
        )
