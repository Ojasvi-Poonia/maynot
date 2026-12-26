# Security Policy

## Security design of `maynot`

`maynot` inspects untrusted repository configuration files statically:

- **Zero runtime dependencies:** relies solely on the Python 3.11+ standard library.
- **No command execution:** shell commands listed in `maynot.toml` or passed to `maynot explain` are never executed.
- **No hook, server, or script execution:** hooks (`PreToolUse`, `BeforeTool`, `.codex/hooks.json`), MCP servers, `apiKeyHelper`, and external safety checkers in agent settings are never run.
- **Safe Starlark parsing:** `.codex/rules/*.rules` files are parsed with `ast.parse()` accepting only literal `prefix_rule(...)` and `host_executable(...)` calls—never `eval()` or `exec()`.
- **Safe subprocess invocation:** when invoking the locally installed `codex` binary (`codex execpolicy check`), arguments are passed as an explicit argv list with `shell=False`, `stdin=subprocess.DEVNULL`, and a bounded timeout.

## Reporting a vulnerability

If you discover a security vulnerability in `maynot`—such as arbitrary code execution while parsing repository settings, or a model defect that causes `maynot` to falsely report `blocked` when a real agent allows an action—please report it responsibly:

- Use GitHub's **Private Vulnerability Reporting** feature on this repository if enabled, or contact the maintainer directly via the email address listed in `pyproject.toml`.
- Please do not open a public issue containing an exploit before a fix is ready.
- Include the exact agent version, minimal configuration files, command/path tested, expected behavior from official documentation, and observed `maynot` output.
