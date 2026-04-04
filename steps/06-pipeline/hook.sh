#!/usr/bin/env bash
# Step 5: The Composed Pipeline
# PreToolUse ONLY — delegates to pipeline.py which composes all layers.
#
# What's new vs Step 4:
#   - Single pipeline.py entry point composes reputation + sandbox + LLM
#   - Fail-safe parsing: unrecognized install commands still get sandboxed
#   - Structured audit logging
#
# Works with both Claude Code and Codex CLI.
# See claude-hooks.json / codex-hooks.json for agent-specific configs.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INPUT=$(cat)
COMMAND=$(echo "$INPUT" | jq -r '.tool_input.command // empty')
LOG_DIR="${DEP_GUARD_LOG_DIR:-$HOME/.dep-guard/logs}"
mkdir -p "$LOG_DIR"

# Only intercept install commands
if ! echo "$COMMAND" | grep -qE '(npm|yarn|pnpm|bun)\s+(install|add|i)\b|pip3?\s+install\b|uv\s+(pip\s+install|add)\b'; then
    exit 0
fi

# Delegate to pipeline.py
RESULT=$(echo "$INPUT" | python3 "$SCRIPT_DIR/pipeline.py" 2>>"$LOG_DIR/errors.log")
if [ -n "$RESULT" ]; then
    echo "$RESULT"
fi

exit 0
