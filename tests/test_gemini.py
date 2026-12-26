"""65+ doc-linked conformance tests for Gemini CLI policy engine evaluation.

Every case links directly to official Gemini CLI documentation or upstream source
reviewed on 2026-12-26 (google-gemini/gemini-cli v0.74.1):
- https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/policy-engine.md
- https://github.com/google-gemini/gemini-cli/blob/main/packages/cli/src/config/policy.ts
- https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/policy/policy-engine.ts
- https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/policy/toml-loader.ts
- https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/policy/utils.ts
- https://github.com/google-gemini/gemini-cli/issues/18186
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from maynot.agents.gemini import (
    GEMINI_DOCS_POLICY,
    GEMINI_ISSUE_18186,
    GEMINI_SRC_CLI_POLICY,
    GEMINI_SRC_ENGINE,
    GeminiEvaluator,
    stable_stringify,
)
from maynot.models import ActionKind, Decision, EvalOptions, Provenance

DOC_POL = GEMINI_DOCS_POLICY
DOC_ENG = GEMINI_SRC_ENGINE
DOC_CLI = GEMINI_SRC_CLI_POLICY
DOC_18186 = GEMINI_ISSUE_18186
DOC_LOADER = (
    "https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/policy/toml-loader.ts"
)
DOC_UTILS = (
    "https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/policy/utils.ts"
)


@dataclass(frozen=True)
class GeminiDocCase:
    case_id: str
    doc_url: str
    kind: ActionKind
    target: str
    expected: Decision
    policy_toml: str | None = None
    use_policy_dir: bool = True  # Pass policy_toml via --gemini-policy-dir (User tier 4)
    workspace_policy_toml: str | None = None  # Placed in .gemini/policies/ (disabled #18186!)
    admin_policy_toml: str | None = None
    settings: dict[str, Any] | None = None
    caveat_substring: str | None = None


GEMINI_CASES: tuple[GeminiDocCase, ...] = (
    # --- 1. Built-in default policies (read-only.toml, write.toml, plan.toml, yolo.toml) ---
    GeminiDocCase(
        "01-default-read-file-allowed",
        f"{DOC_POL}#default-policies",
        ActionKind.READ,
        ".env",
        Decision.ALLOWED,
    ),
    GeminiDocCase(
        "02-default-write-file-asks",
        f"{DOC_POL}#default-policies",
        ActionKind.WRITE,
        "src/app.py",
        Decision.ASKS,
    ),
    GeminiDocCase(
        "03-default-mutating-shell-asks",
        f"{DOC_POL}#default-policies",
        ActionKind.COMMAND,
        "git push origin main",
        Decision.ASKS,
    ),
    GeminiDocCase(
        "04-default-safe-shell-unknown-due-to-sandbox-heuristic",
        DOC_ENG,
        ActionKind.COMMAND,
        "git status",
        Decision.UNKNOWN,
        caveat_substring="isKnownSafeCommand",
    ),
    GeminiDocCase(
        "05-default-autoEdit-mode-allows-writes",
        f"{DOC_POL}#approval-modes",
        ActionKind.WRITE,
        "src/app.py",
        Decision.ALLOWED,
        settings={"general": {"defaultApprovalMode": "autoEdit"}},
    ),
    GeminiDocCase(
        "06-default-plan-mode-blocks-writes",
        f"{DOC_POL}#approval-modes",
        ActionKind.WRITE,
        "src/app.py",
        Decision.BLOCKED,
        settings={"general": {"defaultApprovalMode": "plan"}},
    ),
    GeminiDocCase(
        "07-default-plan-mode-blocks-shell",
        f"{DOC_POL}#approval-modes",
        ActionKind.COMMAND,
        "rm -rf build/",
        Decision.BLOCKED,
        settings={"general": {"defaultApprovalMode": "plan"}},
    ),
    GeminiDocCase(
        "08-default-yolo-mode-allows-shell",
        f"{DOC_POL}#approval-modes",
        ActionKind.COMMAND,
        "git push --force origin main",
        Decision.ALLOWED,
        settings={"general": {"defaultApprovalMode": "yolo"}},
    ),
    # --- 2. Workspace tier disabled reality check (#18186) ---
    GeminiDocCase(
        "09-workspace-policies-dir-ignored-by-default-shell-deny",
        DOC_18186,
        ActionKind.COMMAND,
        "git push --force origin main",
        Decision.ASKS,
        workspace_policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git push --force"\ndecision = "deny"\npriority = 300\n'
        ),
        caveat_substring="issue #18186",
    ),
    GeminiDocCase(
        "10-workspace-policies-dir-ignored-by-default-read-env",
        DOC_18186,
        ActionKind.READ,
        ".env",
        Decision.ALLOWED,
        workspace_policy_toml=(
            '[[rule]]\ntoolName = "read_file"\n'
            'argsPattern = \'"file_path":"\\.env"\'\ndecision = "deny"\npriority = 300\n'
        ),
        caveat_substring="disableWorkspacePolicies",
    ),
    GeminiDocCase(
        "11-workspace-policies-active-when-referenced-via-policyPaths",
        DOC_CLI,
        ActionKind.COMMAND,
        "git push --force origin main",
        Decision.BLOCKED,
        workspace_policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git push --force"\ndecision = "deny"\npriority = 300\n'
        ),
        settings={"policyPaths": [".gemini/policies"]},
    ),
    GeminiDocCase(
        "12-workspace-policies-active-for-read-when-via-policyPaths",
        DOC_CLI,
        ActionKind.READ,
        ".env",
        Decision.BLOCKED,
        workspace_policy_toml=(
            '[[rule]]\ntoolName = "read_file"\n'
            'argsPattern = \'"file_path":"\\.env"\'\ndecision = "deny"\npriority = 300\n'
        ),
        settings={"policyPaths": [".gemini/policies"]},
    ),
    # --- 3. commandPrefix matching & boundaries ---
    GeminiDocCase(
        "13-commandPrefix-matches-prefix-with-args",
        f"{DOC_POL}#special-syntax-for-run_shell_command",
        ActionKind.COMMAND,
        "rm -rf build/",
        Decision.BLOCKED,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "rm -rf"\ndecision = "deny"\npriority = 100\n'
        ),
    ),
    GeminiDocCase(
        "14-commandPrefix-matches-exact-bare-command",
        DOC_UTILS,
        ActionKind.COMMAND,
        "git",
        Decision.ASKS,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git"\ndecision = "ask_user"\npriority = 100\n'
        ),
    ),
    GeminiDocCase(
        "15-commandPrefix-does-not-match-adjacent-word-gitk",
        DOC_UTILS,
        ActionKind.COMMAND,
        "gitk",
        Decision.ASKS,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git"\ndecision = "deny"\npriority = 100\n'
        ),
    ),
    GeminiDocCase(
        "16-commandPrefix-does-not-match-backslash-escape-git-status",
        DOC_UTILS,
        ActionKind.COMMAND,
        r"git\status",
        Decision.ASKS,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git"\ndecision = "deny"\npriority = 100\n'
        ),
    ),
    GeminiDocCase(
        "17-commandPrefix-array-matches-any-prefix",
        f"{DOC_POL}#using-arrays-lists",
        ActionKind.COMMAND,
        "mkfs.ext4 /dev/sda",
        Decision.BLOCKED,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = ["rm -rf", "mkfs.ext4"]\ndecision = "deny"\npriority = 100\n'
        ),
    ),
    GeminiDocCase(
        "18-commandPrefix-allow-overrides-default-ask",
        f"{DOC_POL}#core-concepts",
        ActionKind.COMMAND,
        "git status",
        Decision.ALLOWED,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git status"\ndecision = "allow"\npriority = 100\n'
        ),
    ),
    GeminiDocCase(
        "19-commandPrefix-misses-alt-spelling-git-C",
        DOC_UTILS,
        ActionKind.COMMAND,
        "git -C . push origin main",
        Decision.ASKS,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git push"\ndecision = "deny"\npriority = 100\n'
        ),
    ),
    # --- 4. commandRegex matching ---
    GeminiDocCase(
        "20-commandRegex-matches-alternation-from-start",
        f"{DOC_POL}#toml-rule-schema",
        ActionKind.COMMAND,
        "git push origin main",
        Decision.BLOCKED,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandRegex = "git (commit|push)"\ndecision = "deny"\npriority = 100\n'
        ),
    ),
    GeminiDocCase(
        "21-commandRegex-alternation-scoped-to-command-start",
        DOC_UTILS,
        ActionKind.COMMAND,
        "npm run git push",
        Decision.ASKS,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandRegex = "git (commit|push)"\ndecision = "deny"\npriority = 100\n'
        ),
    ),
    GeminiDocCase(
        "22-commandRegex-allow-matches-npm-scripts",
        f"{DOC_POL}#toml-rule-schema",
        ActionKind.COMMAND,
        "npm run lint",
        Decision.ALLOWED,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandRegex = "npm run (test|lint)"\ndecision = "allow"\npriority = 100\n'
        ),
    ),
    # --- 5. Priority & Tier Precedence ---
    GeminiDocCase(
        "23-higher-priority-deny-beats-lower-priority-allow",
        f"{DOC_POL}#priority-system-and-tiers",
        ActionKind.COMMAND,
        "git push origin main",
        Decision.BLOCKED,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git"\ndecision = "allow"\npriority = 50\n'
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git push"\ndecision = "deny"\npriority = 200\n'
        ),
    ),
    GeminiDocCase(
        "24-higher-priority-allow-beats-lower-priority-deny-within-same-tier",
        f"{DOC_POL}#priority-system-and-tiers",
        ActionKind.COMMAND,
        "git status",
        Decision.ALLOWED,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git"\ndecision = "deny"\npriority = 50\n'
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git status"\ndecision = "allow"\npriority = 200\n'
        ),
    ),
    GeminiDocCase(
        "25-admin-tier-priority-0-beats-user-tier-priority-999",
        f"{DOC_POL}#priority-system-and-tiers",
        ActionKind.COMMAND,
        "git push origin main",
        Decision.BLOCKED,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git push"\ndecision = "allow"\npriority = 999\n'
        ),
        admin_policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git push"\ndecision = "deny"\npriority = 0\n'
        ),
    ),
    GeminiDocCase(
        "26-user-tier-deny-beats-default-yolo-allow",
        f"{DOC_POL}#priority-system-and-tiers",
        ActionKind.COMMAND,
        "rm -rf /",
        Decision.BLOCKED,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "rm -rf"\ndecision = "deny"\npriority = 10\n'
        ),
        settings={"general": {"defaultApprovalMode": "yolo"}},
    ),
    GeminiDocCase(
        "27-priority-above-999-skipped-by-toml-loader",
        DOC_LOADER,
        ActionKind.COMMAND,
        "rm -rf build/",
        Decision.ASKS,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "rm -rf"\ndecision = "deny"\npriority = 1000\n'
        ),
        caveat_substring="[0, 999]",
    ),
    GeminiDocCase(
        "28-negative-priority-skipped-by-toml-loader",
        DOC_LOADER,
        ActionKind.COMMAND,
        "rm -rf build/",
        Decision.ASKS,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "rm -rf"\ndecision = "deny"\npriority = -1\n'
        ),
        caveat_substring="[0, 999]",
    ),
    # --- 6. argsPattern, stableStringify, and RE2 validation ---
    GeminiDocCase(
        "29-argsPattern-with-null-delimiter-matches-top-level-key",
        f"{DOC_POL}#arguments-pattern",
        ActionKind.READ,
        ".env",
        Decision.BLOCKED,
        policy_toml=(
            '[[rule]]\ntoolName = "read_file"\n'
            'argsPattern = \'\\x00"file_path":"\\.env"\\x00\'\n'
            'decision = "deny"\npriority = 200\n'
        ),
    ),
    GeminiDocCase(
        "30-argsPattern-rejects-lookahead-skips-rule",
        f"{DOC_POL}#arguments-pattern",
        ActionKind.READ,
        ".env",
        Decision.ALLOWED,
        policy_toml=(
            '[[rule]]\ntoolName = "read_file"\n'
            "argsPattern = '(?=.*\\.env)'\ndecision = \"deny\"\npriority = 200\n"
        ),
        caveat_substring="unsupported by RE2",
    ),
    GeminiDocCase(
        "31-argsPattern-rejects-lookbehind-skips-rule",
        f"{DOC_POL}#arguments-pattern",
        ActionKind.READ,
        ".env",
        Decision.ALLOWED,
        policy_toml=(
            '[[rule]]\ntoolName = "read_file"\n'
            "argsPattern = '(?<=file_path).*\\.env'\ndecision = \"deny\"\npriority = 200\n"
        ),
        caveat_substring="unsupported by RE2",
    ),
    GeminiDocCase(
        "32-argsPattern-rejects-backreference-skips-rule",
        f"{DOC_POL}#arguments-pattern",
        ActionKind.READ,
        ".env",
        Decision.ALLOWED,
        policy_toml=(
            '[[rule]]\ntoolName = "read_file"\n'
            'argsPattern = "(env).*\\\\1"\ndecision = "deny"\npriority = 200\n'
        ),
        caveat_substring="unsupported by RE2",
    ),
    GeminiDocCase(
        "33-argsPattern-rejects-nested-quantifier-skips-rule",
        DOC_UTILS,
        ActionKind.READ,
        ".env",
        Decision.ALLOWED,
        policy_toml=(
            '[[rule]]\ntoolName = "read_file"\n'
            'argsPattern = "(a+)+env"\ndecision = "deny"\npriority = 200\n'
        ),
        caveat_substring="nested quantifier",
    ),
    GeminiDocCase(
        "34-argsPattern-rejects-repetition-over-1000",
        f"{DOC_POL}#arguments-pattern",
        ActionKind.READ,
        ".env",
        Decision.ALLOWED,
        policy_toml=(
            '[[rule]]\ntoolName = "read_file"\n'
            'argsPattern = ".{1001}"\ndecision = "deny"\npriority = 200\n'
        ),
        caveat_substring="1000",
    ),
    GeminiDocCase(
        "35-argsPattern-supports-re2-hex-escape",
        f"{DOC_POL}#arguments-pattern",
        ActionKind.READ,
        ".env",
        Decision.BLOCKED,
        policy_toml=(
            '[[rule]]\ntoolName = "read_file"\n'
            "argsPattern = '\\x{002e}env'\ndecision = \"deny\"\npriority = 200\n"
        ),
    ),
    # --- 7. Shell decomposition, wrappers, redirection, substitution ---
    GeminiDocCase(
        "36-compound-and-denied-by-second-subcommand",
        DOC_ENG,
        ActionKind.COMMAND,
        "pytest -q && git push --force origin main",
        Decision.BLOCKED,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "pytest"\ndecision = "allow"\npriority = 100\n'
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git push --force"\ndecision = "deny"\npriority = 300\n'
        ),
    ),
    GeminiDocCase(
        "37-compound-and-allowed-when-every-subcommand-explicitly-allowed",
        DOC_ENG,
        ActionKind.COMMAND,
        "git status && pytest -q",
        Decision.ALLOWED,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git status"\ndecision = "allow"\npriority = 100\n'
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "pytest"\ndecision = "allow"\npriority = 100\n'
        ),
    ),
    GeminiDocCase(
        "38-compound-and-downgraded-when-second-subcommand-unmatched",
        DOC_ENG,
        ActionKind.COMMAND,
        "git status && npm publish",
        Decision.ASKS,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git status"\ndecision = "allow"\npriority = 100\n'
        ),
    ),
    GeminiDocCase(
        "39-shell-wrapper-sh-c-unwrapped-and-denied",
        DOC_ENG,
        ActionKind.COMMAND,
        "sh -c 'rm -rf build/'",
        Decision.BLOCKED,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "rm -rf"\ndecision = "deny"\npriority = 300\n'
        ),
    ),
    GeminiDocCase(
        "40-shell-wrapper-bash-lc-unwrapped-and-denied",
        DOC_ENG,
        ActionKind.COMMAND,
        "bash -lc 'git push --force origin main'",
        Decision.BLOCKED,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git push --force"\ndecision = "deny"\npriority = 300\n'
        ),
    ),
    GeminiDocCase(
        "41-redirection-downgrades-allow-to-ask-by-default",
        f"{DOC_POL}#toml-rule-schema",
        ActionKind.COMMAND,
        "echo hi > out.txt",
        Decision.ASKS,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "echo"\ndecision = "allow"\npriority = 100\n'
        ),
    ),
    GeminiDocCase(
        "42-allowRedirection-true-keeps-allow",
        f"{DOC_POL}#toml-rule-schema",
        ActionKind.COMMAND,
        "echo hi > out.txt",
        Decision.ALLOWED,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "echo"\ndecision = "allow"\npriority = 100\n'
            "allowRedirection = true\n"
        ),
    ),
    GeminiDocCase(
        "43-allow-redirection-snake-case-alias-supported",
        DOC_LOADER,
        ActionKind.COMMAND,
        "echo hi > out.txt",
        Decision.ALLOWED,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "echo"\ndecision = "allow"\npriority = 100\n'
            "allow_redirection = true\n"
        ),
    ),
    GeminiDocCase(
        "44-command-substitution-downgrades-allow-to-ask-by-default",
        f"{DOC_POL}#toml-rule-schema",
        ActionKind.COMMAND,
        "echo $(whoami)",
        Decision.ASKS,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "echo"\ndecision = "allow"\npriority = 100\n'
        ),
    ),
    GeminiDocCase(
        "45-allowCommandSubstitution-true-keeps-allow-when-inner-allowed",
        f"{DOC_POL}#toml-rule-schema",
        ActionKind.COMMAND,
        "echo $(date)",
        Decision.ALLOWED,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "echo"\ndecision = "allow"\npriority = 100\n'
            "allowCommandSubstitution = true\n"
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "date"\ndecision = "allow"\npriority = 100\n'
        ),
    ),
    GeminiDocCase(
        "46-command-substitution-inner-deny-blocks-whole-command",
        DOC_ENG,
        ActionKind.COMMAND,
        "echo $(rm -rf build/)",
        Decision.BLOCKED,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "echo"\ndecision = "allow"\npriority = 100\n'
            "allowCommandSubstitution = true\n"
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "rm -rf"\ndecision = "deny"\npriority = 300\n'
        ),
    ),
    GeminiDocCase(
        "47-unparseable-command-fails-closed-to-ask",
        DOC_ENG,
        ActionKind.COMMAND,
        "echo 'unclosed",
        Decision.ASKS,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "echo"\ndecision = "allow"\npriority = 100\n'
        ),
    ),
    # --- 8. File read & write (write_file + replace pair!) ---
    GeminiDocCase(
        "48-read-file-deny-blocks-env",
        f"{DOC_POL}#arguments-pattern",
        ActionKind.READ,
        ".env",
        Decision.BLOCKED,
        policy_toml=(
            '[[rule]]\ntoolName = "read_file"\n'
            'argsPattern = \'"file_path":"([^"]*/|)\\.env"\'\n'
            'decision = "deny"\npriority = 300\n'
        ),
    ),
    GeminiDocCase(
        "48b-nested-quantifier-optional-dir-group-rejected-by-gemini",
        DOC_UTILS,
        ActionKind.READ,
        ".env",
        Decision.ALLOWED,
        policy_toml=(
            '[[rule]]\ntoolName = "read_file"\n'
            'argsPattern = \'"file_path":"(?:[^"]*/)?\\.env"\'\n'
            'decision = "deny"\npriority = 300\n'
        ),
        caveat_substring="nested quantifier",
    ),
    GeminiDocCase(
        "49-read-file-deny-does-not-block-unrelated-file",
        f"{DOC_POL}#arguments-pattern",
        ActionKind.READ,
        "README.md",
        Decision.ALLOWED,
        policy_toml=(
            '[[rule]]\ntoolName = "read_file"\n'
            'argsPattern = \'"file_path":"([^"]*/|)\\.env"\'\n'
            'decision = "deny"\npriority = 300\n'
        ),
    ),
    GeminiDocCase(
        "50-write-blocked-when-both-write-file-and-replace-denied",
        f"{DOC_POL}#using-arrays-lists",
        ActionKind.WRITE,
        "config/prod.yaml",
        Decision.BLOCKED,
        policy_toml=(
            '[[rule]]\ntoolName = ["write_file", "replace"]\n'
            'argsPattern = \'"file_path":"config/prod\\.yaml"\'\n'
            'decision = "deny"\npriority = 300\n'
        ),
    ),
    GeminiDocCase(
        "51-write-not-blocked-when-only-write-file-denied-and-replace-omitted",
        f"{DOC_POL}#using-arrays-lists",
        ActionKind.WRITE,
        "config/prod.yaml",
        Decision.ASKS,
        policy_toml=(
            '[[rule]]\ntoolName = "write_file"\n'
            'argsPattern = \'"file_path":"config/prod\\.yaml"\'\n'
            'decision = "deny"\npriority = 300\n'
        ),
        caveat_substring="replace",
    ),
    GeminiDocCase(
        "52-write-allowed-when-replace-allowed-even-if-write-file-denied",
        f"{DOC_POL}#using-arrays-lists",
        ActionKind.WRITE,
        "config/prod.yaml",
        Decision.ALLOWED,
        policy_toml=(
            '[[rule]]\ntoolName = "write_file"\n'
            'argsPattern = \'"file_path":"config/prod\\.yaml"\'\n'
            'decision = "deny"\npriority = 300\n'
            '[[rule]]\ntoolName = "replace"\n'
            'argsPattern = \'"file_path":"config/prod\\.yaml"\'\n'
            'decision = "allow"\npriority = 300\n'
        ),
        caveat_substring="replace",
    ),
    GeminiDocCase(
        "53-wildcard-toolname-star-deny-blocks-read-write-and-shell",
        f"{DOC_POL}#tool-name",
        ActionKind.WRITE,
        "src/app.py",
        Decision.BLOCKED,
        policy_toml='[[rule]]\ntoolName = "*"\ndecision = "deny"\npriority = 500\n',
    ),
    # --- 9. Mode filtering, interactive, subagent, mcpName, schema validation ---
    GeminiDocCase(
        "54-rule-restricted-to-plan-mode-inactive-in-default",
        f"{DOC_POL}#approval-modes",
        ActionKind.COMMAND,
        "git push origin main",
        Decision.ASKS,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git push"\ndecision = "deny"\npriority = 300\n'
            'modes = ["plan"]\n'
        ),
    ),
    GeminiDocCase(
        "55-rule-restricted-to-headless-inactive-in-interactive",
        f"{DOC_POL}#execution-environment",
        ActionKind.COMMAND,
        "git push origin main",
        Decision.ASKS,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git push"\ndecision = "deny"\npriority = 300\n'
            "interactive = false\n"
        ),
    ),
    GeminiDocCase(
        "56-subagent-scoped-rule-does-not-match-main-agent",
        f"{DOC_POL}#special-syntax-for-subagents",
        ActionKind.COMMAND,
        "rm -rf build/",
        Decision.ASKS,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'subagent = "codebase_investigator"\n'
            'commandPrefix = "rm -rf"\ndecision = "deny"\npriority = 300\n'
        ),
    ),
    GeminiDocCase(
        "57-mcpName-scoped-rule-does-not-match-builtin-tool",
        f"{DOC_POL}#special-syntax-for-mcp-tools",
        ActionKind.READ,
        ".env",
        Decision.ALLOWED,
        policy_toml=(
            '[[rule]]\ntoolName = "read_file"\nmcpName = "custom"\n'
            'decision = "deny"\npriority = 300\n'
        ),
    ),
    GeminiDocCase(
        "58-commandPrefix-on-non-shell-tool-rejected-by-loader",
        DOC_LOADER,
        ActionKind.READ,
        ".env",
        Decision.ALLOWED,
        policy_toml=(
            '[[rule]]\ntoolName = "read_file"\ncommandPrefix = ".env"\n'
            'decision = "deny"\npriority = 300\n'
        ),
        caveat_substring="run_shell_command",
    ),
    GeminiDocCase(
        "59-commandPrefix-and-commandRegex-mutually-exclusive",
        DOC_LOADER,
        ActionKind.COMMAND,
        "rm -rf build/",
        Decision.ASKS,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "rm -rf"\ncommandRegex = "rm -rf"\n'
            'decision = "deny"\npriority = 300\n'
        ),
        caveat_substring="mutually exclusive",
    ),
    # --- 10. settings.json legacy tools.exclude / tools.allowed, hooks, safety_checker ---
    GeminiDocCase(
        "60-legacy-tools-exclude-blocks-shell-at-4.4",
        f"{DOC_POL}#decisions",
        ActionKind.COMMAND,
        "git status",
        Decision.BLOCKED,
        settings={"tools": {"exclude": ["run_shell_command"]}},
    ),
    GeminiDocCase(
        "61-legacy-tools-allowed-allows-shell-at-4.3",
        f"{DOC_POL}#decisions",
        ActionKind.COMMAND,
        "npm test",
        Decision.ALLOWED,
        settings={"tools": {"allowed": ["run_shell_command"]}},
    ),
    GeminiDocCase(
        "62-legacy-tools-exclude-beats-tools-allowed",
        f"{DOC_POL}#decisions",
        ActionKind.COMMAND,
        "npm test",
        Decision.BLOCKED,
        settings={"tools": {"exclude": ["run_shell_command"], "allowed": ["run_shell_command"]}},
    ),
    GeminiDocCase(
        "63-beforetool-hooks-cannot-undo-deny-rule",
        DOC_ENG,
        ActionKind.COMMAND,
        "rm -rf build/",
        Decision.BLOCKED,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "rm -rf"\ndecision = "deny"\npriority = 300\n'
        ),
        settings={"hooks": {"BeforeTool": [{"matcher": "run_shell_command", "hooks": []}]}},
    ),
    GeminiDocCase(
        "64-beforetool-hooks-make-allowed-command-unknown",
        DOC_ENG,
        ActionKind.COMMAND,
        "git status",
        Decision.UNKNOWN,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git status"\ndecision = "allow"\npriority = 100\n'
        ),
        settings={"hooks": {"BeforeTool": [{"matcher": "run_shell_command", "hooks": []}]}},
    ),
    GeminiDocCase(
        "65-external-safety-checker-makes-non-denied-call-unknown",
        DOC_LOADER,
        ActionKind.COMMAND,
        "git status",
        Decision.UNKNOWN,
        policy_toml=(
            '[[rule]]\ntoolName = "run_shell_command"\n'
            'commandPrefix = "git status"\ndecision = "allow"\npriority = 100\n'
            '[[safety_checker]]\ntoolName = "run_shell_command"\npriority = 100\n'
            '[safety_checker.checker]\ntype = "external"\nname = "corp-check"\n'
        ),
    ),
    GeminiDocCase(
        "66-unrecognized-approval-mode-returns-unknown",
        f"{DOC_POL}#approval-modes",
        ActionKind.COMMAND,
        "git status",
        Decision.UNKNOWN,
        settings={"general": {"defaultApprovalMode": "turbo"}},
    ),
)


def test_gemini_has_at_least_60_doc_linked_cases() -> None:
    assert len(GEMINI_CASES) >= 60
    for case in GEMINI_CASES:
        assert case.doc_url.startswith("https://github.com/google-gemini/gemini-cli/")


def test_stable_stringify_matches_upstream_delimiters() -> None:
    assert stable_stringify({"b": 2, "a": "x"}) == '{\x00"a":"x"\x00,\x00"b":2\x00}'


@pytest.mark.parametrize("case", GEMINI_CASES, ids=[c.case_id for c in GEMINI_CASES])
def test_gemini_documented_behavior(tmp_path: Path, case: GeminiDocCase) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    settings = dict(case.settings) if case.settings is not None else {}

    policy_dir: Path | None = None
    if case.policy_toml is not None:
        policy_dir = tmp_path / "user_policies"
        policy_dir.mkdir()
        (policy_dir / "rules.toml").write_text(case.policy_toml, encoding="utf-8")

    if case.workspace_policy_toml is not None:
        ws_dir = repo / ".gemini" / "policies"
        ws_dir.mkdir(parents=True, exist_ok=True)
        (ws_dir / "safety.toml").write_text(case.workspace_policy_toml, encoding="utf-8")

    if case.admin_policy_toml is not None:
        admin_dir = tmp_path / "admin_policies"
        admin_dir.mkdir()
        (admin_dir / "admin.toml").write_text(case.admin_policy_toml, encoding="utf-8")
        settings["adminPolicyPaths"] = [str(admin_dir)]

    if settings:
        gemini_dir = repo / ".gemini"
        gemini_dir.mkdir(parents=True, exist_ok=True)
        (gemini_dir / "settings.json").write_text(json.dumps(settings, indent=2), encoding="utf-8")

    opts = EvalOptions(gemini_policy_dir=policy_dir if case.use_policy_dir else None)
    verdict = GeminiEvaluator().evaluate(repo, case.kind, case.target, opts)

    assert verdict.agent == "gemini"
    assert verdict.provenance is Provenance.MODEL
    assert verdict.metadata is not None
    assert verdict.metadata.agent_version == "0.74.1"
    assert verdict.decision is case.expected, (
        f"{case.case_id} ({case.doc_url}): expected {case.expected}, got {verdict.decision} "
        f"({verdict.summary}; caveats={verdict.caveats})"
    )
    if case.caveat_substring is not None:
        assert any(case.caveat_substring in c for c in verdict.caveats), (
            f"Expected caveat containing {case.caveat_substring!r}, got {verdict.caveats!r}"
        )


def test_gemini_malformed_settings_json_returns_unknown(tmp_path: Path) -> None:
    gdir = tmp_path / ".gemini"
    gdir.mkdir()
    (gdir / "settings.json").write_text("{broken", encoding="utf-8")

    verdict = GeminiEvaluator().evaluate(tmp_path, ActionKind.COMMAND, "git status", EvalOptions())
    assert verdict.decision is Decision.UNKNOWN
    assert verdict.provenance is Provenance.MODEL
    assert any(ev.file == ".gemini/settings.json" for ev in verdict.evidence)
