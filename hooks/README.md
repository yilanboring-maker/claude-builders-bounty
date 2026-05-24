# Destructive Bash Guard Hook

This Claude Code `PreToolUse` hook blocks destructive Bash commands before they run.

## Install

Run these two commands from this repository:

```bash
mkdir -p ~/.claude/hooks && cp hooks/block_destructive_bash.py ~/.claude/hooks/block_destructive_bash.py
python3 ~/.claude/hooks/block_destructive_bash.py --install
```

The installer registers the hook in `~/.claude/settings.json` for `PreToolUse` events with the `Bash` matcher.

## What It Blocks

- `rm -rf`
- `DROP TABLE`
- `TRUNCATE`
- `DELETE FROM` without a `WHERE` clause
- `git push --force` and `git push -f`

Blocked attempts are written to `~/.claude/hooks/blocked.log` as JSON lines containing:

- timestamp
- matched pattern
- attempted command
- project path
- reason

## Behavior

Safe commands exit with code `0` and do not write output. Blocked commands exit with code `2` and print a clear message to stderr so Claude Code can explain why the tool call was denied.

## Test

```bash
python3 hooks/test_block_destructive_bash.py
```
