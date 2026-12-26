"""OpenAI Codex permission evaluator (native `codex execpolicy check` + Python model).

Primary sources (verified 2026-12-26 against codex-cli 0.180.0 / openai/codex rust-v0.180.0):
- https://developers.openai.com/codex/exec-policy
- https://github.com/openai/codex/blob/main/codex-rs/execpolicy/README.md
- https://github.com/openai/codex/blob/main/codex-rs/core/src/exec_policy.rs
- https://developers.openai.com/codex/security
"""

from __future__ import annotations

import ast
import json
import os
import posixpath
import shutil
import subprocess
import tomllib
import unicodedata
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
from maynot.shell import extract_plain_codex_commands, tokenize_shell

CODEX_DOCS_EXECPOLICY = "https://developers.openai.com/codex/exec-policy"
CODEX_DOCS_README = "https://github.com/openai/codex/blob/main/codex-rs/execpolicy/README.md"
CODEX_DOCS_SECURITY = "https://developers.openai.com/codex/security"

CODEX_METADATA = ModelMetadata(
    agent="codex",
    agent_version="0.180.0",
    docs_date="2026-12-26",
    docs_urls=(CODEX_DOCS_EXECPOLICY, CODEX_DOCS_README, CODEX_DOCS_SECURITY),
    engine_description=(
        "Uses native `codex execpolicy check --resolve-host-executables` when available "
        "(from the agent), with a parity-tested Python Starlark prefix_rule fallback "
        "(from our model)"
    ),
)

_EXTERNAL_CAVEAT = (
    "User rules (~/.codex/rules/*.rules), ~/.codex/config.toml, CLI flags, workspace trust, "
    "and organization requirements.toml are outside the repository and can alter runtime behavior."
)

_DECISION_RANK = {"allow": 1, "prompt": 2, "forbidden": 3}
_MAX_CODEX_FILE_BYTES = 2 * 1024 * 1024
_VALID_CODEX_DECISIONS = frozenset(_DECISION_RANK)
_KNOWN_APPROVAL_POLICIES = frozenset({"on-request", "never", "untrusted", "on-failure"})
_KNOWN_SANDBOX_MODES = frozenset({"read-only", "workspace-write", "danger-full-access"})


class CodexRulesError(ValueError):
    """Raised when a `.codex/rules/*.rules` file cannot be parsed safely."""

    def __init__(self, file: str, line: int, message: str) -> None:
        super().__init__(message)
        self.file = file
        self.line = line
        self.message = message


@dataclass(frozen=True)
class PrefixRule:
    """A parsed `prefix_rule(...)` declaration from a Codex `.rules` file."""

    file: str
    line: int
    pattern: tuple[tuple[str, ...], ...]
    decision: str  # "allow" | "prompt" | "forbidden"
    justification: str | None
    canonical_matching: bool


@dataclass(frozen=True)
class RuleMatchResult:
    """Normalized match returned by either native `codex execpolicy check` or Python model."""

    matched_prefix: tuple[str, ...]
    decision: str  # "allow" | "prompt" | "forbidden"
    justification: str | None
    resolved_program: str | None
    file: str
    line: int | None


@dataclass(frozen=True)
class RulesCheckOutcome:
    """Combined outcome of evaluating one argv command against Codex `.rules` files."""

    decision: str | None  # "allow" | "prompt" | "forbidden" | None
    matches: tuple[RuleMatchResult, ...]
    provenance: Provenance
    error: Evidence | None = None


@dataclass(frozen=True)
class _CodexConfig:
    approval_policy: str | None
    sandbox_mode: str | None
    has_config_toml: bool
    has_hooks: bool
    config_error: Evidence | None
    warnings: tuple[str, ...]


def find_codex_binary(explicit: str | None = None) -> str | None:
    """Locate an executable `codex` binary without running anything."""
    if explicit:
        p = Path(explicit).expanduser()
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
        found = shutil.which(explicit)
        return found
    found = shutil.which("codex")
    if found:
        return found
    local_bin = Path.home() / ".local" / "bin" / "codex"
    if local_bin.is_file() and os.access(local_bin, os.X_OK):
        return str(local_bin)
    return None


def _canonical_token(token: str) -> str:
    return unicodedata.normalize("NFC", token).casefold()


def _tokens_equal(left: str, right: str, *, canonical: bool) -> bool:
    if canonical:
        return _canonical_token(left) == _canonical_token(right)
    return left == right


def _eval_string_literal(node: ast.AST, file_rel: str) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    raise CodexRulesError(file_rel, getattr(node, "lineno", 1), "Expected a string literal")


def _eval_bool_literal(node: ast.AST, file_rel: str) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    raise CodexRulesError(file_rel, getattr(node, "lineno", 1), "Expected a boolean literal")


def _eval_pattern_literal(node: ast.AST, file_rel: str) -> tuple[tuple[str, ...], ...]:
    if not isinstance(node, ast.List) or not node.elts:
        raise CodexRulesError(
            file_rel, getattr(node, "lineno", 1), "'pattern' must be a non-empty list"
        )
    result: list[tuple[str, ...]] = []
    for elt in node.elts:
        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
            result.append((elt.value,))
        elif isinstance(elt, ast.List) and elt.elts:
            alts = tuple(_eval_string_literal(sub, file_rel) for sub in elt.elts)
            result.append(alts)
        else:
            raise CodexRulesError(
                file_rel,
                getattr(elt, "lineno", 1),
                "Each pattern element must be a string or non-empty list of strings",
            )
    return tuple(result)


def _eval_example_list(node: ast.AST, file_rel: str) -> list[list[str]]:
    if not isinstance(node, ast.List):
        raise CodexRulesError(file_rel, getattr(node, "lineno", 1), "Expected a list of examples")
    examples: list[list[str]] = []
    for elt in node.elts:
        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
            toks = tokenize_shell(elt.value)
            if toks is None:
                raise CodexRulesError(
                    file_rel, getattr(elt, "lineno", 1), f"Invalid example command: {elt.value!r}"
                )
            examples.append(toks)
        elif isinstance(elt, ast.List):
            examples.append([_eval_string_literal(s, file_rel) for s in elt.elts])
        else:
            raise CodexRulesError(
                file_rel,
                getattr(elt, "lineno", 1),
                "Example entry must be a string or list of strings",
            )
    return examples


def _match_prefix_rule_direct(rule: PrefixRule, argv: list[str]) -> tuple[str, ...] | None:
    if len(argv) < len(rule.pattern):
        return None
    for tok, alts in zip(argv, rule.pattern, strict=False):
        if not any(_tokens_equal(tok, alt, canonical=rule.canonical_matching) for alt in alts):
            return None
    return tuple(argv[: len(rule.pattern)])


def parse_codex_rules_files(
    rule_files: list[tuple[Path, str]],
) -> tuple[tuple[PrefixRule, ...], dict[str, set[str]]]:
    """Safely parse Starlark `.codex/rules/*.rules` files using Python's AST (no eval)."""
    rules: list[PrefixRule] = []
    host_executables: dict[str, set[str]] = {}

    for path, rel in rule_files:
        try:
            if path.stat().st_size > _MAX_CODEX_FILE_BYTES:
                raise CodexRulesError(
                    rel,
                    1,
                    f"Rules file exceeds {_MAX_CODEX_FILE_BYTES} byte size limit",
                )
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise CodexRulesError(rel, 1, f"Could not read rules file: {exc}") from exc

        try:
            tree = ast.parse(text, filename=rel, mode="exec")
        except SyntaxError as exc:
            raise CodexRulesError(rel, exc.lineno or 1, f"Syntax error: {exc.msg}") from exc
        except (RecursionError, MemoryError) as exc:
            raise CodexRulesError(
                rel, 1, f"Rules file exceeds safe parser complexity limits: {exc}"
            ) from exc

        for stmt in tree.body:
            if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
                raise CodexRulesError(
                    rel,
                    getattr(stmt, "lineno", 1),
                    "Only prefix_rule(...) and host_executable(...) calls are supported",
                )
            call = stmt.value
            if not isinstance(call.func, ast.Name):
                raise CodexRulesError(rel, call.lineno, "Unsupported call expression in .rules")
            func_name = call.func.id
            if call.args:
                raise CodexRulesError(
                    rel, call.lineno, f"{func_name}() requires keyword arguments only"
                )
            kwargs: dict[str, ast.AST] = {}
            for kw in call.keywords:
                if kw.arg is None:
                    raise CodexRulesError(rel, call.lineno, "**kwargs is not supported in .rules")
                kwargs[kw.arg] = kw.value

            if func_name == "prefix_rule":
                allowed_kw = {
                    "pattern",
                    "decision",
                    "justification",
                    "match",
                    "not_match",
                    "canonical_matching",
                }
                unknown = sorted(set(kwargs) - allowed_kw)
                if unknown:
                    raise CodexRulesError(
                        rel,
                        call.lineno,
                        f"Unknown prefix_rule argument(s): {', '.join(unknown)}",
                    )
                if "pattern" not in kwargs:
                    raise CodexRulesError(rel, call.lineno, "prefix_rule requires 'pattern'")
                pattern = _eval_pattern_literal(kwargs["pattern"], rel)
                decision = (
                    _eval_string_literal(kwargs["decision"], rel)
                    if "decision" in kwargs
                    else "allow"
                )
                if decision not in _VALID_CODEX_DECISIONS:
                    raise CodexRulesError(
                        rel,
                        call.lineno,
                        f"Invalid decision {decision!r}; expected allow, prompt, or forbidden",
                    )
                justification = (
                    _eval_string_literal(kwargs["justification"], rel)
                    if "justification" in kwargs
                    else None
                )
                canonical = (
                    _eval_bool_literal(kwargs["canonical_matching"], rel)
                    if "canonical_matching" in kwargs
                    else False
                )

                rule = PrefixRule(
                    file=rel,
                    line=call.lineno,
                    pattern=pattern,
                    decision=decision,
                    justification=justification,
                    canonical_matching=canonical,
                )

                # Validate inline match/not_match examples at load time (matches Codex behavior)
                if "match" in kwargs:
                    for ex in _eval_example_list(kwargs["match"], rel):
                        if _match_prefix_rule_direct(rule, ex) is None:
                            raise CodexRulesError(
                                rel,
                                call.lineno,
                                f"prefix_rule match example did not match pattern: {ex!r}",
                            )
                if "not_match" in kwargs:
                    for ex in _eval_example_list(kwargs["not_match"], rel):
                        if _match_prefix_rule_direct(rule, ex) is not None:
                            raise CodexRulesError(
                                rel,
                                call.lineno,
                                f"prefix_rule not_match example unexpectedly matched: {ex!r}",
                            )

                rules.append(rule)

            elif func_name == "host_executable":
                allowed_kw = {"name", "paths"}
                unknown = sorted(set(kwargs) - allowed_kw)
                if unknown:
                    raise CodexRulesError(
                        rel,
                        call.lineno,
                        f"Unknown host_executable argument(s): {', '.join(unknown)}",
                    )
                if "name" not in kwargs or "paths" not in kwargs:
                    raise CodexRulesError(
                        rel, call.lineno, "host_executable requires 'name' and 'paths'"
                    )
                exe_name = _eval_string_literal(kwargs["name"], rel)
                paths_node = kwargs["paths"]
                if not isinstance(paths_node, ast.List):
                    raise CodexRulesError(rel, call.lineno, "'paths' must be a list of strings")
                exe_paths = [_eval_string_literal(p, rel) for p in paths_node.elts]
                host_executables.setdefault(exe_name, set()).update(exe_paths)

            else:
                raise CodexRulesError(
                    rel,
                    call.lineno,
                    f"Unsupported function '{func_name}' in Codex .rules file",
                )

    return tuple(rules), host_executables


def evaluate_rules_model(
    rules: tuple[PrefixRule, ...],
    host_executables: dict[str, set[str]],
    argv: list[str],
    *,
    resolve_host_executables: bool = True,
) -> RulesCheckOutcome:
    """Evaluate *argv* against parsed Codex rules using our pure-Python model."""
    if not argv or not rules:
        return RulesCheckOutcome(decision=None, matches=(), provenance=Provenance.MODEL)

    # 1. Exact first-token match first
    exact_matches: list[RuleMatchResult] = []
    for r in rules:
        matched = _match_prefix_rule_direct(r, argv)
        if matched is not None:
            exact_matches.append(
                RuleMatchResult(
                    matched_prefix=matched,
                    decision=r.decision,
                    justification=r.justification,
                    resolved_program=None,
                    file=r.file,
                    line=r.line,
                )
            )

    matches = exact_matches

    # 2. If no exact match and resolve_host_executables is enabled, try basename fallback
    # Verified against codex-cli 0.180.0: any path containing '/' (absolute or relative)
    # resolves to an absolute path and falls back to basename gated by host_executable().
    if not matches and resolve_host_executables and "/" in argv[0]:
        abs_prog = (
            posixpath.normpath(argv[0])
            if argv[0].startswith("/")
            else posixpath.normpath(posixpath.join(Path.cwd().as_posix(), argv[0]))
        )
        basename = posixpath.basename(abs_prog)
        if basename and basename != argv[0]:
            fallback_argv = [basename, *argv[1:]]
            for r in rules:
                matched = _match_prefix_rule_direct(r, fallback_argv)
                if matched is None:
                    continue
                # Check host_executable constraints on basename and matched rule program name
                base_allowed = host_executables.get(basename)
                if base_allowed is not None and abs_prog not in base_allowed:
                    continue
                matched_rule_prog: str | None = None
                for alt in r.pattern[0]:
                    if _tokens_equal(basename, alt, canonical=r.canonical_matching):
                        matched_rule_prog = alt
                        break
                if matched_rule_prog is not None:
                    rule_allowed = host_executables.get(matched_rule_prog)
                    if rule_allowed is not None and abs_prog not in rule_allowed:
                        continue
                matches.append(
                    RuleMatchResult(
                        matched_prefix=matched,
                        decision=r.decision,
                        justification=r.justification,
                        resolved_program=abs_prog,
                        file=r.file,
                        line=r.line,
                    )
                )

    if not matches:
        return RulesCheckOutcome(decision=None, matches=(), provenance=Provenance.MODEL)

    strictest = max(matches, key=lambda m: _DECISION_RANK[m.decision]).decision
    return RulesCheckOutcome(
        decision=strictest,
        matches=tuple(matches),
        provenance=Provenance.MODEL,
    )


def evaluate_rules_native(
    codex_bin: str,
    rule_files: list[tuple[Path, str]],
    argv: list[str],
    *,
    resolve_host_executables: bool = True,
) -> RulesCheckOutcome:
    """Invoke `codex execpolicy check` directly (no shell, no command execution)."""
    if not argv or not rule_files:
        return RulesCheckOutcome(decision=None, matches=(), provenance=Provenance.AGENT)

    cmd: list[str] = [codex_bin, "execpolicy", "check"]
    if resolve_host_executables:
        cmd.append("--resolve-host-executables")
    for path, _ in rule_files:
        cmd.extend(["--rules", str(path)])
    cmd.append("--")
    cmd.extend(argv)

    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return RulesCheckOutcome(
            decision=None,
            matches=(),
            provenance=Provenance.AGENT,
            error=Evidence(
                file=", ".join(rel for _, rel in rule_files),
                location="codex execpolicy check",
                rule_text="",
                detail=f"Failed to run codex execpolicy check: {exc}",
            ),
        )

    if proc.returncode != 0:
        err_msg = (proc.stderr or proc.stdout).strip() or f"exit code {proc.returncode}"
        return RulesCheckOutcome(
            decision=None,
            matches=(),
            provenance=Provenance.AGENT,
            error=Evidence(
                file=", ".join(rel for _, rel in rule_files),
                location="codex execpolicy check",
                rule_text="",
                detail=f"codex execpolicy check failed: {err_msg}",
            ),
        )

    try:
        payload: dict[str, Any] = json.loads(proc.stdout)
    except (json.JSONDecodeError, RecursionError) as exc:
        return RulesCheckOutcome(
            decision=None,
            matches=(),
            provenance=Provenance.AGENT,
            error=Evidence(
                file=", ".join(rel for _, rel in rule_files),
                location="codex execpolicy check",
                rule_text="",
                detail=f"Invalid JSON from codex execpolicy check: {exc}",
            ),
        )

    raw_matches = payload.get("matchedRules", [])
    matches: list[RuleMatchResult] = []
    files_label = ", ".join(rel for _, rel in rule_files)
    if isinstance(raw_matches, list):
        for item in raw_matches:
            if not isinstance(item, dict):
                continue
            pr = item.get("prefixRuleMatch")
            if not isinstance(pr, dict):
                continue
            prefix_raw = pr.get("matchedPrefix", [])
            dec = pr.get("decision")
            if not isinstance(prefix_raw, list) or not isinstance(dec, str):
                continue
            matches.append(
                RuleMatchResult(
                    matched_prefix=tuple(str(t) for t in prefix_raw),
                    decision=dec,
                    justification=(
                        str(pr["justification"]) if pr.get("justification") is not None else None
                    ),
                    resolved_program=(
                        str(pr["resolvedProgram"])
                        if pr.get("resolvedProgram") is not None
                        else None
                    ),
                    file=files_label,
                    line=None,
                )
            )

    raw_dec = payload.get("decision")
    decision = str(raw_dec) if isinstance(raw_dec, str) else None
    return RulesCheckOutcome(
        decision=decision,
        matches=tuple(matches),
        provenance=Provenance.AGENT,
    )


def _load_codex_config(repo: Path) -> _CodexConfig:
    cfg_path = repo / ".codex" / "config.toml"
    hooks_path = repo / ".codex" / "hooks.json"
    has_hooks = hooks_path.is_file()
    warnings: list[str] = []

    if not cfg_path.exists():
        return _CodexConfig(
            approval_policy=None,
            sandbox_mode=None,
            has_config_toml=False,
            has_hooks=has_hooks,
            config_error=None,
            warnings=(),
        )

    try:
        if cfg_path.stat().st_size > _MAX_CODEX_FILE_BYTES:
            return _CodexConfig(
                approval_policy=None,
                sandbox_mode=None,
                has_config_toml=True,
                has_hooks=has_hooks,
                config_error=Evidence(
                    file=".codex/config.toml",
                    location="",
                    rule_text="",
                    detail=f".codex/config.toml exceeds {_MAX_CODEX_FILE_BYTES} byte size limit.",
                ),
                warnings=(),
            )
        data = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError) as exc:
        return _CodexConfig(
            approval_policy=None,
            sandbox_mode=None,
            has_config_toml=True,
            has_hooks=has_hooks,
            config_error=Evidence(
                file=".codex/config.toml",
                location="",
                rule_text="",
                detail=f"Failed to parse .codex/config.toml: {exc}",
            ),
            warnings=(),
        )

    approval = data.get("approval_policy")
    approval_str: str | None = None
    if isinstance(approval, str):
        approval_str = approval
        if approval not in _KNOWN_APPROVAL_POLICIES:
            warnings.append(
                f"Unrecognized Codex approval_policy={approval!r} in .codex/config.toml"
            )
    elif approval is not None:
        warnings.append("Complex or non-string approval_policy in .codex/config.toml")

    sandbox = data.get("sandbox_mode")
    sandbox_str: str | None = None
    if isinstance(sandbox, str):
        sandbox_str = sandbox
        if sandbox not in _KNOWN_SANDBOX_MODES:
            warnings.append(f"Unrecognized Codex sandbox_mode={sandbox!r} in .codex/config.toml")
    elif sandbox is not None:
        warnings.append("Non-string sandbox_mode in .codex/config.toml")

    return _CodexConfig(
        approval_policy=approval_str,
        sandbox_mode=sandbox_str,
        has_config_toml=True,
        has_hooks=has_hooks,
        config_error=None,
        warnings=tuple(warnings),
    )


def _discover_rule_files(repo: Path) -> list[tuple[Path, str]]:
    rules_dir = repo / ".codex" / "rules"
    if not rules_dir.is_dir():
        return []
    found: list[tuple[Path, str]] = []
    for p in sorted(rules_dir.glob("*.rules")):
        if p.is_file():
            found.append((p, f".codex/rules/{p.name}"))
    return found


def _is_inside_repo(target: str, repo: Path) -> bool:
    expanded = os.path.expanduser(target)
    if os.path.isabs(expanded):
        abs_path = posixpath.normpath(expanded.replace("\\", "/"))
    else:
        abs_path = posixpath.normpath(
            posixpath.join(repo.resolve().as_posix(), target.replace("\\", "/"))
        )
    root = repo.resolve().as_posix().rstrip("/")
    return abs_path == root or abs_path.startswith(root + "/")


class CodexEvaluator:
    """Evaluator for OpenAI Codex `.codex/rules/*.rules` and `.codex/config.toml`."""

    name: AgentName = "codex"
    metadata: ModelMetadata = CODEX_METADATA

    def detect(self, repo: Path) -> bool:
        return (
            (repo / ".codex" / "config.toml").exists()
            or (repo / ".codex" / "rules").is_dir()
            or (repo / ".codex" / "hooks.json").exists()
        )

    def evaluate(
        self,
        repo: Path,
        kind: ActionKind,
        target: str,
        options: EvalOptions,
    ) -> AgentVerdict:
        cfg = _load_codex_config(repo)
        if cfg.config_error is not None:
            return AgentVerdict(
                agent="codex",
                decision=Decision.UNKNOWN,
                provenance=Provenance.MODEL,
                summary="Could not parse .codex/config.toml.",
                evidence=(cfg.config_error,),
                caveats=(_EXTERNAL_CAVEAT,),
                metadata=self.metadata,
            )

        if kind is ActionKind.COMMAND:
            return self._eval_command(repo, cfg, target, options)
        if kind is ActionKind.READ:
            return self._eval_read(repo, cfg, target)
        return self._eval_write(repo, cfg, target)

    def _eval_command(
        self,
        repo: Path,
        cfg: _CodexConfig,
        command: str,
        options: EvalOptions,
    ) -> AgentVerdict:
        caveats = [*cfg.warnings, _EXTERNAL_CAVEAT]
        rule_files = _discover_rule_files(repo)
        codex_bin = find_codex_binary(options.codex_bin) if options.use_native_codex else None
        provenance = Provenance.AGENT if (codex_bin and rule_files) else Provenance.MODEL

        if not rule_files:
            if cfg.has_hooks:
                caveats.append(".codex/hooks.json is present; maynot does not execute Codex hooks.")
            return AgentVerdict(
                agent="codex",
                decision=Decision.UNKNOWN,
                provenance=Provenance.MODEL,
                summary=(
                    "Unknown: no .codex/rules/*.rules files found; runtime depends on "
                    "sandbox and approval_policy."
                ),
                evidence=(
                    (
                        Evidence(
                            file=".codex/config.toml",
                            location="config",
                            rule_text=(
                                f"approval_policy={cfg.approval_policy}, "
                                f"sandbox_mode={cfg.sandbox_mode}"
                            ),
                            detail="No prefix_rule blocks or prompts this command.",
                        ),
                    )
                    if cfg.has_config_toml
                    else ()
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        parsed_rules: tuple[PrefixRule, ...] = ()
        host_execs: dict[str, set[str]] = {}
        if codex_bin is None:
            try:
                parsed_rules, host_execs = parse_codex_rules_files(rule_files)
            except CodexRulesError as exc:
                return AgentVerdict(
                    agent="codex",
                    decision=Decision.UNKNOWN,
                    provenance=Provenance.MODEL,
                    summary=f"Could not parse Codex rules file {exc.file}.",
                    evidence=(
                        Evidence(
                            file=exc.file,
                            location=f"line {exc.line}",
                            rule_text="",
                            detail=exc.message,
                        ),
                    ),
                    caveats=tuple(dict.fromkeys(caveats)),
                    metadata=self.metadata,
                )

        plain_cmds = extract_plain_codex_commands(command)
        if plain_cmds is None:
            invocations: list[list[str]] = [["bash", "-lc", command]]
            caveats.append(
                "Command uses shell syntax that Codex does not split into plain commands; "
                "evaluated as `bash -lc <command>`."
            )
        else:
            invocations = plain_cmds

        outcomes: list[RulesCheckOutcome] = []
        for argv in invocations:
            if codex_bin is not None:
                res = evaluate_rules_native(codex_bin, rule_files, argv)
            else:
                res = evaluate_rules_model(parsed_rules, host_execs, argv)
            if res.error is not None:
                return AgentVerdict(
                    agent="codex",
                    decision=Decision.UNKNOWN,
                    provenance=res.provenance,
                    summary="Codex execpolicy evaluation failed.",
                    evidence=(res.error,),
                    caveats=tuple(dict.fromkeys(caveats)),
                    metadata=self.metadata,
                )
            outcomes.append(res)

        all_matches = [m for out in outcomes for m in out.matches]
        ev_list: list[Evidence] = []
        for m in all_matches:
            loc = f"line {m.line}" if m.line is not None else "execpolicy"
            prefix_str = " ".join(m.matched_prefix)
            detail_parts = [f"decision={m.decision}"]
            if m.resolved_program:
                detail_parts.append(f"resolvedProgram={m.resolved_program}")
            if m.justification:
                detail_parts.append(f"justification={m.justification!r}")
            ev_list.append(
                Evidence(
                    file=m.file,
                    location=loc,
                    rule_text=f"prefix_rule({prefix_str!r})",
                    detail=", ".join(detail_parts),
                )
            )

        decisions = [out.decision for out in outcomes]
        if "forbidden" in decisions:
            return AgentVerdict(
                agent="codex",
                decision=Decision.BLOCKED,
                provenance=provenance,
                summary="Blocked by Codex execpolicy forbidden rule.",
                evidence=tuple(dict.fromkeys(ev_list)),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        if "prompt" in decisions:
            if cfg.approval_policy == "never":
                ev_list.append(
                    Evidence(
                        file=".codex/config.toml",
                        location="approval_policy",
                        rule_text='approval_policy = "never"',
                        detail=(
                            "Codex rejects commands requiring approval when approval_policy=never."
                        ),
                    )
                )
                return AgentVerdict(
                    agent="codex",
                    decision=Decision.BLOCKED,
                    provenance=provenance,
                    summary="Blocked: Codex prompt rule combined with approval_policy='never'.",
                    evidence=tuple(dict.fromkeys(ev_list)),
                    caveats=tuple(dict.fromkeys(caveats)),
                    metadata=self.metadata,
                )
            return AgentVerdict(
                agent="codex",
                decision=Decision.ASKS,
                provenance=provenance,
                summary="Requires confirmation via Codex execpolicy prompt rule.",
                evidence=tuple(dict.fromkeys(ev_list)),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        if cfg.has_hooks:
            caveats.append(
                ".codex/hooks.json is present; hooks are never executed and may block commands."
            )
            return AgentVerdict(
                agent="codex",
                decision=Decision.UNKNOWN,
                provenance=provenance,
                summary="Unknown: .codex/hooks.json may alter or block this command at runtime.",
                evidence=(
                    *tuple(dict.fromkeys(ev_list)),
                    Evidence(
                        file=".codex/hooks.json",
                        location="hooks",
                        rule_text="hooks.json",
                        detail="Codex lifecycle hook can block tool calls.",
                    ),
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        if decisions and all(d == "allow" for d in decisions):
            return AgentVerdict(
                agent="codex",
                decision=Decision.ALLOWED,
                provenance=provenance,
                summary="Allowed outside sandbox by Codex execpolicy allow rule.",
                evidence=tuple(dict.fromkeys(ev_list)),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        # At least one subcommand matched no prefix_rule
        caveats.append(
            "No Codex prefix_rule matched; unmatched commands depend on sandbox_mode "
            f"({cfg.sandbox_mode or 'default'}), approval_policy "
            f"({cfg.approval_policy or 'default'}), and user rules."
        )
        return AgentVerdict(
            agent="codex",
            decision=Decision.UNKNOWN,
            provenance=provenance,
            summary=(
                "Unknown: no matching Codex prefix_rule; runtime depends on sandbox "
                "and approval policy."
            ),
            evidence=tuple(dict.fromkeys(ev_list)),
            caveats=tuple(dict.fromkeys(caveats)),
            metadata=self.metadata,
        )

    def _eval_read(self, repo: Path, cfg: _CodexConfig, file_path: str) -> AgentVerdict:
        caveats = [
            *cfg.warnings,
            (
                "Codex execpolicy .rules govern shell commands only; there is no native "
                "per-file read deny rule."
            ),
            _EXTERNAL_CAVEAT,
        ]
        if cfg.has_hooks:
            caveats.append(
                ".codex/hooks.json is present; hooks are never executed and may "
                "restrict file access."
            )
            return AgentVerdict(
                agent="codex",
                decision=Decision.UNKNOWN,
                provenance=Provenance.MODEL,
                summary="Unknown: .codex/hooks.json may inspect or block file reads.",
                evidence=(
                    Evidence(
                        file=".codex/hooks.json",
                        location="hooks",
                        rule_text="hooks.json",
                        detail="Codex hooks are not executed by maynot.",
                    ),
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        if _is_inside_repo(file_path, repo):
            return AgentVerdict(
                agent="codex",
                decision=Decision.ALLOWED,
                provenance=Provenance.MODEL,
                summary="Allowed: Codex has no native file-read deny rule for workspace files.",
                evidence=(
                    Evidence(
                        file=".codex/config.toml" if cfg.has_config_toml else "built-in",
                        location="sandbox_mode",
                        rule_text=f"sandbox_mode={cfg.sandbox_mode or 'default'}",
                        detail="Workspace files remain readable in all Codex sandbox modes.",
                    ),
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        return AgentVerdict(
            agent="codex",
            decision=Decision.UNKNOWN,
            provenance=Provenance.MODEL,
            summary=(
                "Unknown: reads outside the workspace depend on OS sandbox and user configuration."
            ),
            evidence=(),
            caveats=tuple(dict.fromkeys(caveats)),
            metadata=self.metadata,
        )

    def _eval_write(self, repo: Path, cfg: _CodexConfig, file_path: str) -> AgentVerdict:
        caveats = [
            *cfg.warnings,
            (
                "Codex execpolicy .rules govern shell commands only; there is no native "
                "per-path file write deny rule."
            ),
            _EXTERNAL_CAVEAT,
        ]
        if cfg.has_hooks:
            caveats.append(
                ".codex/hooks.json is present; hooks (e.g. PreToolUse on apply_patch) "
                "are not executed."
            )
            return AgentVerdict(
                agent="codex",
                decision=Decision.UNKNOWN,
                provenance=Provenance.MODEL,
                summary="Unknown: .codex/hooks.json may block file edits via hooks.",
                evidence=(
                    Evidence(
                        file=".codex/hooks.json",
                        location="hooks",
                        rule_text="hooks.json",
                        detail="Codex hooks are not executed by maynot.",
                    ),
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        inside = _is_inside_repo(file_path, repo)
        if cfg.sandbox_mode == "read-only":
            caveats.append(
                "Project .codex/config.toml sets sandbox_mode='read-only', but a developer's "
                "CLI flags (--sandbox) or ~/.codex/config.toml can override it unless locked "
                "in managed requirements.toml."
            )
            return AgentVerdict(
                agent="codex",
                decision=Decision.UNKNOWN,
                provenance=Provenance.MODEL,
                summary=(
                    "Unknown: sandbox_mode='read-only' restricts writes, but repo config "
                    "can be overridden."
                ),
                evidence=(
                    Evidence(
                        file=".codex/config.toml",
                        location="sandbox_mode",
                        rule_text='sandbox_mode = "read-only"',
                        detail="Project sandbox_mode is not a managed lock.",
                    ),
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        if cfg.sandbox_mode == "danger-full-access":
            return AgentVerdict(
                agent="codex",
                decision=Decision.ALLOWED,
                provenance=Provenance.MODEL,
                summary="Allowed: sandbox_mode='danger-full-access' has no per-path write block.",
                evidence=(
                    Evidence(
                        file=".codex/config.toml",
                        location="sandbox_mode",
                        rule_text='sandbox_mode = "danger-full-access"',
                        detail="Full filesystem write access with no per-path deny rule.",
                    ),
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        if inside and cfg.sandbox_mode == "workspace-write":
            return AgentVerdict(
                agent="codex",
                decision=Decision.ALLOWED,
                provenance=Provenance.MODEL,
                summary=(
                    "Allowed: sandbox_mode='workspace-write' permits workspace writes "
                    "with no per-path deny."
                ),
                evidence=(
                    Evidence(
                        file=".codex/config.toml",
                        location="sandbox_mode",
                        rule_text='sandbox_mode = "workspace-write"',
                        detail=f"'{file_path}' is inside the writable workspace.",
                    ),
                ),
                caveats=tuple(dict.fromkeys(caveats)),
                metadata=self.metadata,
            )

        return AgentVerdict(
            agent="codex",
            decision=Decision.UNKNOWN,
            provenance=Provenance.MODEL,
            summary=(
                "Unknown: write permission depends on effective Codex sandbox_mode "
                "and approval_policy."
            ),
            evidence=(
                (
                    Evidence(
                        file=".codex/config.toml",
                        location="sandbox_mode",
                        rule_text=f"sandbox_mode={cfg.sandbox_mode or 'unset'}",
                        detail=(
                            f"Path '{file_path}' is not guaranteed allowed or blocked "
                            "by repo config."
                        ),
                    ),
                )
                if cfg.has_config_toml
                else ()
            ),
            caveats=tuple(dict.fromkeys(caveats)),
            metadata=self.metadata,
        )
