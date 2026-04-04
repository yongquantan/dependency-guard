#!/usr/bin/env bash
# Step 2: Reputation Gating
# Evolved hook: intercepts install commands and checks package reputation
# via Socket.dev before allowing the install.
#
# What's new vs Step 1:
#   - Calls reputation_gate.py to check packages against Socket.dev
#   - Can DENY installs if reputation score is below threshold
#
# Works with both Claude Code and Codex CLI (same stdin JSON format).
# See claude-hooks.json / codex-hooks.json for agent-specific configs.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Use venv python if available (has modal, anthropic), fall back to system python3
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
PYTHON="${REPO_ROOT}/.venv/bin/python3"
[ -x "$PYTHON" ] || PYTHON="python3"
export PYTHONPATH="$REPO_ROOT/lib:${PYTHONPATH:-}"
# Auto-load .env if present (for SOCKET_API_TOKEN, ANTHROPIC_API_KEY, etc.)
[ -f "$REPO_ROOT/.env" ] && set -a && source "$REPO_ROOT/.env" && set +a
INPUT=$(cat)
COMMAND=$(echo "$INPUT" | jq -r '.tool_input.command // empty')

# Match install commands
if echo "$COMMAND" | grep -qE '(npm|yarn|pnpm|bun)\s+(install|add|i)\b|pip3?\s+install\b|uv\s+(pip\s+install|add)\b'; then
    LOG_DIR="${DEP_GUARD_LOG_DIR:-/tmp/dep-guard}"
    mkdir -p "$LOG_DIR"
    echo "[dep-guard] $(date -Iseconds) INSTALL: $COMMAND" >> "$LOG_DIR/installs.log"

    # Pipe the original JSON to the reputation gate
    # If it outputs JSON with a deny decision, forward that to Claude Code
    RESULT=$(echo "$INPUT" | $PYTHON "$SCRIPT_DIR/reputation_gate.py")

    if [ -n "$RESULT" ]; then
        echo "$RESULT"
    fi

    exit 0
fi

exit 0
