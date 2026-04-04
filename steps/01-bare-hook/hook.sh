#!/usr/bin/env bash
# Step 1: The Bare Hook
# The simplest possible dependency hook: intercept install commands, log them, allow freely without any checks.
#
# This is the foundation. Claude Code's PreToolUse hook receives the full tool
# call as JSON on stdin. We pattern-match on the command and extract the package name.
#
# Exit codes:
#   0 = allow (no JSON output means "proceed")
#   2 = deny  (with JSON output explaining why)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Use venv python if available (has rich for colored output)
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
PYTHON="${REPO_ROOT}/.venv/bin/python3"
[ -x "$PYTHON" ] || PYTHON="python3"
export PYTHONPATH="$REPO_ROOT/lib:${PYTHONPATH:-}"
# Auto-load .env if present (for SOCKET_API_TOKEN, ANTHROPIC_API_KEY, etc.)
[ -f "$REPO_ROOT/.env" ] && set -a && source "$REPO_ROOT/.env" && set +a

INPUT=$(cat)
COMMAND=$(echo "$INPUT" | jq -r '.tool_input.command // empty')

# Match npm/yarn/pnpm/bun install, pip install, uv pip install, uv add
if echo "$COMMAND" | grep -qE '(npm|yarn|pnpm|bun)\s+(install|add|i)\b|pip3?\s+install\b|uv\s+(pip\s+install|add)\b'; then
    LOG_DIR="${DEP_GUARD_LOG_DIR:-$HOME/.dep-guard/logs}"
    mkdir -p "$LOG_DIR"
    echo "[dep-guard] $(date -Iseconds) INSTALL: $COMMAND" >> "$LOG_DIR/installs.log"

    # Show colored progress
    $PYTHON -c "
from progress import DepGuardProgress
p = DepGuardProgress('bare-hook', '$LOG_DIR')
p.done('Intercepted: $COMMAND')
p.result('allow', 'Logged and allowed')
" || true

    exit 0
fi

# Not an install command, pass through
exit 0
