"""End-to-end CLI tests for `maynot check` and `maynot explain`."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from maynot.cli import main

STEP0_REPO = Path(__file__).parent / "fixtures" / "step0_repo"


def test_cli_check_passing_repo_exits_0(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(
        json.dumps(
            {
                "permissions": {
                    "defaultMode": "default",
                    "deny": ["Bash(git push --force *)", "Read(./.env)"],
                }
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "maynot.toml").write_text(
        """
agents = ["claude"]

[[rule]]
name = "Block force push and .env reads"
commands = ["git push --force origin main"]
read_files = [".env"]
expect = "deny"
""",
        encoding="utf-8",
    )

    code = main(["check", "--repo", str(tmp_path)])
    out = capsys.readouterr().out
    assert code == 0
    assert "Result: PASSED" in out
    assert "from our model" in out


def test_cli_check_failing_repo_exits_1_text_json_sarif(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code_text = main(["check", "--repo", str(STEP0_REPO), "--no-native-codex"])
    out_text = capsys.readouterr().out
    assert code_text == 1
    assert "Result: FAILED" in out_text

    code_json = main(["check", "--repo", str(STEP0_REPO), "--no-native-codex", "--format", "json"])
    out_json = capsys.readouterr().out
    assert code_json == 1
    parsed_json = json.loads(out_json)
    assert parsed_json["passed"] is False
    assert parsed_json["summary"]["total_checks"] == 30

    code_sarif = main(
        ["check", "--repo", str(STEP0_REPO), "--no-native-codex", "--format", "sarif"]
    )
    out_sarif = capsys.readouterr().out
    assert code_sarif == 1
    parsed_sarif = json.loads(out_sarif)
    assert parsed_sarif["version"] == "2.1.0"
    assert len(parsed_sarif["runs"][0]["results"]) == parsed_json["summary"]["failed_checks"]


def test_cli_explain_command_read_write_json(capsys: pytest.CaptureFixture[str]) -> None:
    code_cmd = main(
        [
            "explain",
            "git push --force origin main",
            "--repo",
            str(STEP0_REPO),
            "--no-native-codex",
            "--format",
            "json",
        ]
    )
    cmd_data = json.loads(capsys.readouterr().out)
    assert code_cmd == 0
    assert {v["agent"]: v["decision"] for v in cmd_data["verdicts"]} == {
        "claude": "blocked",
        "codex": "blocked",
        "gemini": "asks",
    }

    code_read = main(
        [
            "explain",
            ".env",
            "--kind",
            "read",
            "--repo",
            str(STEP0_REPO),
            "--format",
            "json",
        ]
    )
    read_data = json.loads(capsys.readouterr().out)
    assert code_read == 0
    assert {v["agent"]: v["decision"] for v in read_data["verdicts"]} == {
        "claude": "blocked",
        "codex": "allowed",
        "gemini": "allowed",
    }

    code_write = main(
        [
            "explain",
            "migrations/applied/001.sql",
            "--kind",
            "write",
            "--repo",
            str(STEP0_REPO),
            "--agent",
            "claude",
            "--format",
            "text",
        ]
    )
    write_text = capsys.readouterr().out
    assert code_write == 0
    assert "asks" in write_text
    assert "use Edit(./migrations/applied/**) instead" in write_text


def test_cli_gemini_policy_dir_flag_activates_policies(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(
        [
            "explain",
            ".env",
            "--kind",
            "read",
            "--repo",
            str(STEP0_REPO),
            "--agent",
            "gemini",
            "--gemini-policy-dir",
            str(STEP0_REPO / ".gemini" / "policies"),
            "--format",
            "json",
        ]
    )
    data = json.loads(capsys.readouterr().out)
    assert code == 0
    assert data["verdicts"][0]["decision"] == "blocked"


def test_cli_nonexistent_repo_exits_2() -> None:
    assert main(["check", "--repo", "/nonexistent/path/for/maynot"]) == 2


def test_cli_init_creates_config_for_detected_agents(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text("", encoding="utf-8")

    code = main(["init", "--repo", str(tmp_path)])
    capsys.readouterr()
    config_path = tmp_path / "maynot.toml"
    assert code == 0
    assert config_path.is_file()
    text = config_path.read_text(encoding="utf-8")
    assert 'agents = ["claude", "codex"]' in text
    assert "gemini" not in text
    assert "git push --force" in text
    assert ".env" in text
    assert not (tmp_path / ".gemini").exists()


def test_cli_init_refuses_to_overwrite_existing_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_path = tmp_path / "maynot.toml"
    config_path.write_text("# existing\n", encoding="utf-8")

    code = main(["init", "--repo", str(tmp_path)])
    capsys.readouterr()
    assert code == 2
    assert config_path.read_text(encoding="utf-8") == "# existing\n"


def test_cli_init_with_no_agent_config_omits_agents_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(["init", "--repo", str(tmp_path)])
    capsys.readouterr()
    assert code == 0
    text = (tmp_path / "maynot.toml").read_text(encoding="utf-8")
    assert "agents =" not in text
    assert "[[rule]]" in text
