#!/usr/bin/env python3
"""Claude Code PreToolUse hook that blocks destructive Bash commands."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


HOOKS_DIR = Path.home() / ".claude" / "hooks"
LOG_PATH = HOOKS_DIR / "blocked.log"
SETTINGS_PATH = Path.home() / ".claude" / "settings.json"

BLOCK_PATTERNS = [
    (
        "rm -rf",
        re.compile(
            r"(?is)(?:^|[;&|]\s*)rm\s+"
            r"(?:"
            r"-[^\s-]*r[^\s-]*f[^\s-]*|"
            r"-[^\s-]*f[^\s-]*r[^\s-]*|"
            r"-[^\s]*r[^\s]*\s+-[^\s]*f[^\s]*|"
            r"-[^\s]*f[^\s]*\s+-[^\s]*r[^\s]*"
            r")\b"
        ),
        "Recursive forced removal can delete large parts of the project or filesystem.",
    ),
    (
        "DROP TABLE",
        re.compile(r"(?is)\bdrop\s+table\b"),
        "DROP TABLE is destructive and should require explicit human review.",
    ),
    (
        "TRUNCATE",
        re.compile(r"(?is)\btruncate(?:\s+table)?\b"),
        "TRUNCATE removes table data and should require explicit human review.",
    ),
    (
        "git push --force",
        re.compile(r"(?is)(?:^|[;&|]\s*)git\s+push\b[^\n;&|]*(?:--force(?:-with-lease)?|-f)\b"),
        "Force pushing can rewrite shared history.",
    ),
]

DELETE_FROM_RE = re.compile(r"(?is)\bdelete\s+from\b(?P<tail>.*?)(?:;|$)")
WHERE_RE = re.compile(r"(?is)\bwhere\b")
DISPLAY_ONLY_RE = re.compile(r"(?is)^\s*(?:echo|printf)\b")
SHELL_CONTROL_RE = re.compile(r"[|;&`$()]")


def load_stdin_payload() -> dict[str, Any]:
    raw_input = sys.stdin.read()
    if not raw_input.strip():
        return {}
    try:
        payload = json.loads(raw_input)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Hook input was not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("Hook input JSON must be an object.")
    return payload


def get_bash_command(payload: dict[str, Any]) -> str | None:
    if payload.get("hook_event_name") != "PreToolUse":
        return None
    if payload.get("tool_name") != "Bash":
        return None

    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return None

    command = tool_input.get("command")
    return command if isinstance(command, str) else None


def find_block_reason(command: str) -> tuple[str, str] | None:
    for label, pattern, reason in BLOCK_PATTERNS:
        if label in {"DROP TABLE", "TRUNCATE"} and is_display_only(command):
            continue
        if pattern.search(command):
            return label, reason

    for match in DELETE_FROM_RE.finditer(command):
        if is_display_only(command):
            continue
        tail = match.group("tail")
        if not WHERE_RE.search(tail):
            return (
                "DELETE FROM without WHERE",
                "DELETE FROM without a WHERE clause can wipe an entire table.",
            )

    return None


def is_display_only(command: str) -> bool:
    """Allow plain echo/printf examples that mention dangerous SQL as text."""
    return bool(DISPLAY_ONLY_RE.match(command) and not SHELL_CONTROL_RE.search(command))


def log_block(payload: dict[str, Any], command: str, label: str, reason: str) -> None:
    HOOKS_DIR.mkdir(parents=True, exist_ok=True)
    project_path = payload.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or ""
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "pattern": label,
        "reason": reason,
        "attempted_command": command,
        "project_path": project_path,
    }
    with LOG_PATH.open("a", encoding="utf-8") as log_file:
        log_file.write(json.dumps(record, ensure_ascii=False) + "\n")


def deny(command: str, label: str, reason: str) -> int:
    print(
        "\n".join(
            [
                "Blocked destructive Bash command before execution.",
                f"Matched pattern: {label}",
                f"Reason: {reason}",
                f"Command: {command}",
                f"Log: {LOG_PATH}",
                "Ask the user for explicit confirmation or choose a safer command.",
            ]
        ),
        file=sys.stderr,
    )
    return 2


def install_hook() -> int:
    SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
    script_path = Path(__file__).resolve()
    try:
        mode = script_path.stat().st_mode
        script_path.chmod(mode | stat.S_IXUSR)
    except OSError:
        pass

    if SETTINGS_PATH.exists():
        try:
            settings = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            print(f"Cannot update invalid JSON in {SETTINGS_PATH}: {exc}", file=sys.stderr)
            return 1
    else:
        settings = {}

    hooks = settings.setdefault("hooks", {})
    pre_tool_use = hooks.setdefault("PreToolUse", [])
    command = f'"{sys.executable}" "{script_path}"'
    entry = {
        "matcher": "Bash",
        "hooks": [
            {
                "type": "command",
                "command": command,
            }
        ],
    }

    for existing in pre_tool_use:
        if not isinstance(existing, dict) or existing.get("matcher") != "Bash":
            continue
        existing_hooks = existing.setdefault("hooks", [])
        if entry["hooks"][0] not in existing_hooks:
            existing_hooks.append(entry["hooks"][0])
        break
    else:
        pre_tool_use.append(entry)

    SETTINGS_PATH.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")
    print(f"Installed destructive Bash guard in {SETTINGS_PATH}")
    print(f"Blocked attempts will be logged to {LOG_PATH}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install", action="store_true", help="Register this hook in ~/.claude/settings.json")
    args = parser.parse_args()
    if args.install:
        return install_hook()

    try:
        payload = load_stdin_payload()
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    command = get_bash_command(payload)
    if command is None:
        return 0

    block_reason = find_block_reason(command)
    if block_reason is None:
        return 0

    label, reason = block_reason
    log_block(payload, command, label, reason)
    return deny(command, label, reason)


if __name__ == "__main__":
    raise SystemExit(main())
