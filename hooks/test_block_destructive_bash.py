#!/usr/bin/env python3
"""Smoke tests for the destructive Bash Claude Code hook."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


HOOK = Path(__file__).with_name("block_destructive_bash.py")
TEMP_HOME = tempfile.TemporaryDirectory()


def run_hook(command: str) -> subprocess.CompletedProcess[str]:
    payload = {
        "session_id": "test",
        "transcript_path": "/tmp/test.jsonl",
        "cwd": "/tmp/project",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command},
    }
    return subprocess.run(
        [sys.executable, str(HOOK)],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        env={
            **dict(os.environ),
            "HOME": TEMP_HOME.name,
            "USERPROFILE": TEMP_HOME.name,
        },
        check=False,
    )


def assert_blocked(command: str) -> None:
    result = run_hook(command)
    assert result.returncode == 2, (command, result.returncode, result.stderr)
    assert "Blocked destructive Bash command" in result.stderr


def assert_allowed(command: str) -> None:
    result = run_hook(command)
    assert result.returncode == 0, (command, result.returncode, result.stderr)
    assert result.stderr == ""


def main() -> int:
    blocked = [
        "rm -rf build",
        "git push --force origin main",
        "psql -c 'DROP TABLE users'",
        "mysql -e 'TRUNCATE audit_log'",
        "psql -c 'DELETE FROM sessions'",
    ]
    allowed = [
        "rm -r build",
        "git push origin main",
        "psql -c 'DELETE FROM sessions WHERE id = 1'",
        "echo 'DROP TABLE appears in documentation'",
        "npm test",
    ]

    for command in blocked:
        assert_blocked(command)
    for command in allowed:
        assert_allowed(command)

    print(f"ok - {len(blocked)} blocked cases and {len(allowed)} allowed cases passed")
    TEMP_HOME.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
