"""Static, non-executing shell command parser helpers shared by agent evaluators.

This module inspects shell command strings purely as text and never spawns a
shell or runs any command.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_REDIR_TOKENS = frozenset({">", ">>", "1>", "1>>", "2>", "2>>", "&>", "&>>", "<", "<<", "<<<"})
_OUT_REDIR_RE = re.compile(r"^(?:[0-9]*|&)(>>?)(.*)$")
_IN_REDIR_RE = re.compile(r"^(?:[0-9]*)(<)(.*)$")
_FD_TARGET_RE = re.compile(r"^&(?:\d+|-)$")
_CONTROL_FLOW_LEAD = frozenset({"for", "while", "until", "if", "elif", "then", "do", "else"})


@dataclass(frozen=True)
class ParsedShell:
    """Static decomposition of a shell command string."""

    subcommands: tuple[str, ...]
    nested_commands: tuple[str, ...]
    output_redirects: tuple[str, ...]
    input_redirects: tuple[str, ...]
    tee_targets: tuple[str, ...]
    has_redirection: bool
    has_command_substitution: bool
    parse_error: bool


def _extract_balanced(text: str, start: int, open_ch: str, close_ch: str) -> tuple[str, int] | None:
    """Extract content between balanced *open_ch* and *close_ch* starting at *start*."""
    depth = 0
    in_single = False
    in_double = False
    i = start
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < n:
                i += 1
            elif ch == '"':
                in_double = False
        else:
            if ch == "\\" and i + 1 < n:
                i += 1
            elif ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    return text[start + 1 : i], i
        i += 1
    return None


def _extract_substitutions(command: str) -> tuple[list[str], bool, bool]:
    """Find commands inside `$(...)`, `<(...)`, `>(...)`, and backticks."""
    nested: list[str] = []
    has_sub = False
    parse_error = False
    in_single = False
    in_double = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == '"':
            in_double = not in_double
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = True
            i += 1
            continue
        if ch == "$" and i + 1 < n and command[i + 1] == "(":
            # Skip arithmetic $((...))
            if i + 2 < n and command[i + 2] == "(":
                i += 3
                continue
            has_sub = True
            res = _extract_balanced(command, i + 1, "(", ")")
            if res is None:
                parse_error = True
                break
            inner, end_idx = res
            if inner.strip():
                nested.append(inner.strip())
                sub_nested, _, sub_err = _extract_substitutions(inner)
                nested.extend(sub_nested)
                parse_error = parse_error or sub_err
            i = end_idx + 1
            continue
        if not in_double and ch in ("<", ">") and i + 1 < n and command[i + 1] == "(":
            has_sub = True
            res = _extract_balanced(command, i + 1, "(", ")")
            if res is None:
                parse_error = True
                break
            inner, end_idx = res
            if inner.strip():
                nested.append(inner.strip())
            i = end_idx + 1
            continue
        if ch == "`":
            has_sub = True
            end = i + 1
            while end < n:
                if command[end] == "\\" and end + 1 < n:
                    end += 2
                    continue
                if command[end] == "`":
                    break
                end += 1
            if end >= n:
                parse_error = True
                break
            inner = command[i + 1 : end].strip()
            if inner:
                nested.append(inner)
            i = end + 1
            continue
        i += 1
    if in_single or in_double:
        parse_error = True
    return nested, has_sub, parse_error


_HEREDOC_OP_RE = re.compile(r"<<(-?)\s*(?:'([^']+)'|\"([^\"]+)\"|\\?([A-Za-z0-9_.-]+))")


def _find_pending_heredocs(line: str) -> list[tuple[str, bool]]:
    """Find here-doc delimiters (excluding here-strings `<<<`) in *line*."""
    found: list[tuple[str, bool]] = []
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if in_double:
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if line[i : i + 3] == "<<<":
            i += 3
            continue
        if line[i : i + 2] == "<<":
            m = _HEREDOC_OP_RE.match(line, i)
            if m:
                strip_tabs = m.group(1) == "-"
                delim = m.group(2) or m.group(3) or m.group(4)
                if delim:
                    found.append((delim, strip_tabs))
                i = m.end()
                continue
        i += 1
    return found


def _strip_heredoc_bodies(command: str) -> tuple[str, bool]:
    """Remove here-document body lines so they are never split as shell commands."""
    if "<<" not in command or "\n" not in command:
        return command, False
    lines = command.split("\n")
    kept: list[str] = []
    pending: list[tuple[str, bool]] = []
    for line in lines:
        if pending:
            delim, strip_tabs = pending[0]
            candidate = line.lstrip("\t") if strip_tabs else line
            if candidate == delim:
                pending.pop(0)
            continue
        kept.append(line)
        pending.extend(_find_pending_heredocs(line))
    return "\n".join(kept), bool(pending)


def _split_top_level(command: str) -> tuple[list[str], bool]:
    """Split a command on `&&`, `||`, `;`, `|`, `|&`, `&`, and newlines at depth 0."""
    command, unclosed_heredoc = _strip_heredoc_bodies(command)
    if unclosed_heredoc:
        return [], True
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    paren_depth = 0
    in_backtick = False
    i = 0
    n = len(command)
    expect_rhs = False

    def flush(requires_rhs: bool) -> bool:
        nonlocal expect_rhs
        seg = "".join(buf).strip()
        buf.clear()
        if seg:
            segments.append(seg)
            expect_rhs = requires_rhs
            return True
        return not requires_rhs

    while i < n:
        ch = command[i]
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(command[i + 1])
            i += 2
            continue
        if in_backtick:
            buf.append(ch)
            if ch == "`":
                in_backtick = False
            i += 1
            continue
        if in_double:
            buf.append(ch)
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        if ch == "`":
            in_backtick = True
            buf.append(ch)
            i += 1
            continue
        if ch == "(":
            paren_depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch == ")":
            if paren_depth == 0:
                return [], True
            paren_depth -= 1
            buf.append(ch)
            i += 1
            continue

        if paren_depth == 0:
            two = command[i : i + 2]
            if two in ("&&", "||", "|&"):
                if not flush(requires_rhs=True):
                    return [], True
                i += 2
                continue
            if ch == "|":
                if not flush(requires_rhs=True):
                    return [], True
                i += 1
                continue
            if ch == "&":
                # Preserve redirections such as `2>&1`, `&>`, `<&3`.
                prev_ch = command[i - 1] if i > 0 else ""
                next_ch = command[i + 1] if i + 1 < n else ""
                if prev_ch in (">", "<") or next_ch == ">":
                    buf.append(ch)
                    i += 1
                    continue
                flush(requires_rhs=False)
                i += 1
                continue
            if ch in (";", "\n"):
                flush(requires_rhs=False)
                i += 1
                continue

        buf.append(ch)
        i += 1

    if in_single or in_double or in_backtick or paren_depth != 0:
        return [], True

    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
        expect_rhs = False
    if expect_rhs:
        return [], True
    return segments, False


def tokenize_shell(segment: str) -> list[str] | None:
    """Safely tokenize a single shell segment with `shlex`, returning None on syntax error."""
    try:
        return shlex.split(segment, posix=True)
    except ValueError:
        return None


def _strip_subshell_wrappers(seg: str) -> str:
    s = seg.strip()
    while s.startswith("(") and s.endswith(")"):
        res = _extract_balanced(s, 0, "(", ")")
        if res is not None and res[1] == len(s) - 1:
            s = res[0].strip()
        else:
            break
    return s


def _strip_control_keywords(seg: str) -> list[str]:
    """Extract inner commands from simple `do ...; done` / `then ...; fi` clauses."""
    s = seg.strip()
    if not s:
        return []
    tokens = tokenize_shell(s)
    if not tokens:
        return [s]
    # Remove trailing `done`/`fi`
    while tokens and tokens[-1] in ("done", "fi"):
        tokens.pop()
    if not tokens:
        return []
    if tokens[0] in ("do", "then", "else"):
        rest = " ".join(tokens[1:]).strip()
        return [rest] if rest else []
    if tokens[0] in _CONTROL_FLOW_LEAD:
        return []
    return [s]


def _extract_redirections_and_clean(segment: str) -> tuple[str, list[str], list[str], bool]:
    """Scan a single segment for file redirections and return cleaned command text."""
    try:
        lexer = shlex.shlex(segment, posix=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        raw_tokens = list(lexer)
    except ValueError:
        return segment, [], [], False

    out_targets: list[str] = []
    in_targets: list[str] = []
    clean_tokens: list[str] = []
    has_redir = False

    i = 0
    n = len(raw_tokens)
    while i < n:
        tok = raw_tokens[i]
        if tok in ("<<", "<<<"):
            has_redir = True
            i += 2
            continue
        if tok.startswith("<<<") or tok.startswith("<<"):
            has_redir = True
            i += 1
            continue

        m_out = _OUT_REDIR_RE.match(tok)
        if m_out:
            has_redir = True
            attached = m_out.group(2)
            target: str | None = None
            if attached:
                target = attached
            elif i + 1 < n:
                target = raw_tokens[i + 1]
                i += 1
            if target and target != "/dev/null" and not _FD_TARGET_RE.match(target):
                out_targets.append(target)
            i += 1
            continue

        m_in = _IN_REDIR_RE.match(tok)
        if m_in:
            has_redir = True
            attached = m_in.group(2)
            target = None
            if attached:
                target = attached
            elif i + 1 < n:
                target = raw_tokens[i + 1]
                i += 1
            if target and target != "/dev/null" and not _FD_TARGET_RE.match(target):
                in_targets.append(target)
            i += 1
            continue

        clean_tokens.append(tok)
        i += 1

    cleaned = " ".join(shlex.quote(t) if any(ch.isspace() for ch in t) else t for t in clean_tokens)
    return cleaned, out_targets, in_targets, has_redir


def _extract_tee_targets(segment: str) -> list[str]:
    tokens = tokenize_shell(segment)
    if not tokens:
        return []
    # Skip leading env assignments
    idx = 0
    while idx < len(tokens) and _ENV_ASSIGN_RE.match(tokens[idx]):
        idx += 1
    if idx >= len(tokens) or tokens[idx] != "tee":
        return []
    targets: list[str] = []
    for tok in tokens[idx + 1 :]:
        if tok == "--":
            continue
        if tok.startswith("-"):
            continue
        if tok != "/dev/null":
            targets.append(tok)
    return targets


def parse_shell_command(command: str) -> ParsedShell:
    """Parse *command* statically into subcommands, nested payloads, and redirections."""
    nested_subs, has_sub, sub_err = _extract_substitutions(command)
    top_segments, split_err = _split_top_level(command)
    parse_error = sub_err or split_err

    subcommands: list[str] = []
    nested_all: list[str] = []
    out_redirects: list[str] = []
    in_redirects: list[str] = []
    tee_targets: list[str] = []
    has_redir = False

    def collect_segment(seg: str, is_nested: bool) -> None:
        nonlocal has_redir
        unwrapped = _strip_subshell_wrappers(seg)
        if unwrapped != seg.strip():
            # Split inside subshell recursively
            inner_segs, inner_err = _split_top_level(unwrapped)
            if inner_err:
                return
            for inner in inner_segs:
                collect_segment(inner, is_nested=True)
            return

        for candidate in _strip_control_keywords(unwrapped):
            cleaned, outs, ins, saw_redir = _extract_redirections_and_clean(candidate)
            has_redir = has_redir or saw_redir
            out_redirects.extend(outs)
            in_redirects.extend(ins)
            tee_targets.extend(_extract_tee_targets(cleaned))
            if cleaned:
                if is_nested:
                    nested_all.append(cleaned)
                else:
                    subcommands.append(cleaned)

    for seg in top_segments:
        collect_segment(seg, is_nested=False)

    for nsub in nested_subs:
        inner_segs, _ = _split_top_level(nsub)
        for inner in inner_segs:
            collect_segment(inner, is_nested=True)

    return ParsedShell(
        subcommands=tuple(subcommands),
        nested_commands=tuple(nested_all),
        output_redirects=tuple(out_redirects),
        input_redirects=tuple(in_redirects),
        tee_targets=tuple(tee_targets),
        has_redirection=has_redir,
        has_command_substitution=has_sub,
        parse_error=parse_error,
    )


def extract_plain_codex_commands(command: str) -> list[list[str]] | None:
    """Split plain compound commands the same way Codex's `parse_shell_lc_plain_commands` does.

    Returns a list of argv token lists when the command consists solely of plain
    subcommands joined by `&&`, `||`, `;`, or `|` without redirections,
    substitutions, subshells, backgrounding, globs, or env assignments.
    Returns `None` when complex shell syntax is present (meaning Codex passes
    the raw command as `["bash", "-lc", command]`).
    """
    stripped = command.strip()
    if not stripped:
        return None
    # Reject syntax that Codex does not split into plain commands
    if "\n" in stripped:
        return None
    _, has_sub, sub_err = _extract_substitutions(stripped)
    if has_sub or sub_err:
        return None

    in_single = False
    in_double = False
    i = 0
    n = len(stripped)
    while i < n:
        ch = stripped[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if in_double:
            if ch == '"':
                in_double = False
            elif ch in ("$", "`"):
                return None
            i += 1
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch in (">", "<", "(", ")", "{", "}", "$", "`", "*", "?", "~"):
            return None
        elif ch == "&":
            if i + 1 < n and stripped[i + 1] == "&":
                i += 2
                continue
            return None
        elif ch == "|" and i + 1 < n and stripped[i + 1] == "&":
            return None
        i += 1

    if in_single or in_double:
        return None

    segments, split_err = _split_top_level(stripped)
    if split_err or not segments:
        return None

    result: list[list[str]] = []
    for seg in segments:
        tokens = tokenize_shell(seg)
        if not tokens:
            return None
        if _ENV_ASSIGN_RE.match(tokens[0]):
            return None
        if any(tok in _REDIR_TOKENS for tok in tokens):
            return None
        result.append(tokens)
    return result


def is_env_assignment(token: str) -> bool:
    """Return True if *token* looks like `NAME=value`."""
    return bool(_ENV_ASSIGN_RE.match(token))
