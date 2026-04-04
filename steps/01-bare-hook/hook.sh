#!/usr/bin/env bash
# Step 1: The Bare Hook
# The simplest possible dependency hook: intercept install commands, log them, allow freely.
#
# This is the foundation. Claude Code's PreToolUse hook receives the full tool
# call as JSON on stdin. We pattern-match on the command and extract the package name.
#
# Configure in settings.json:
# {
#   "hooks": {
#     "PreToolUse": [{
#       "matcher": "Bash",
#       "hooks": [{"type": "command", "command": "bash steps/01-bare-hook/hook.sh"}]
#     }]
#   }
# }
#
# Exit codes:
#   0 = allow (no JSON output means "proceed")
#   2 = deny  (with JSON output explaining why)
set -euo pipefail

INPUT=$(cat)
COMMAND=$(echo "$INPUT" | jq -r '.tool_input.command // empty')

# Match npm/yarn/pnpm/bun install, pip install, uv pip install, uv add
if echo "$COMMAND" | grep -qE '(npm|yarn|pnpm|bun)\s+(install|add|i)\b|pip3?\s+install\b|uv\s+(pip\s+install|add)\b'; then
    LOG_DIR="${DEP_GUARD_LOG_DIR:-/tmp/dep-guard}"
    mkdir -p "$LOG_DIR"
    echo "[dep-guard] $(date -Iseconds) INSTALL: $COMMAND" >> "$LOG_DIR/installs.log"
    exit 0
fi

# Not an install command, pass through
exit 0

# To test this: 
# - Run the hook.sh file on an agent that is trying to install a package.
# echo '{"tool_input":{"command":"npm install axios"}}' | bash steps/01-bare-hook/hook.sh
# cat /tmp/dep-guard/installs.log
# - Should log the command & exit 0 (allow)
# 
# - Now try a non-install command to confirm it passes through silently
# echo '{"tool_input":{"command":"npm run build"}}' | bash steps/01-bare-hook/hook.sh                                                                      