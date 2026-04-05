#!/usr/bin/env bash
# DepGuard packaged runtime hook.
# PreToolUse ONLY — delegates to pipeline.py which composes reputation
# and sandbox analysis into one decision.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${DEP_GUARD_PYTHON:-python3}"
INPUT=$(cat)
COMMAND=$(echo "$INPUT" | jq -r '.tool_input.command // empty')
LOG_DIR="${DEP_GUARD_LOG_DIR:-$HOME/.dep-guard/logs}"
mkdir -p "$LOG_DIR"

# Only intercept install commands
if ! echo "$COMMAND" | grep -qE '(npm|yarn|pnpm|bun)\s+(install|add|i)\b|pip3?\s+install\b|uv\s+(pip\s+install|add)\b'; then
    exit 0
fi

# Delegate to pipeline.py
RESULT=$(echo "$INPUT" | $PYTHON "$SCRIPT_DIR/pipeline.py")
if [ -n "$RESULT" ]; then
    echo "$RESULT"
fi

exit 0
