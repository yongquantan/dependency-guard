#!/usr/bin/env bash
# Step 3: Filesystem Snapshotting — Modal Sandbox Edition
#
# PreToolUse ONLY. No PostToolUse needed — the install runs inside a Modal
# sandbox, gets analyzed there, and is only allowed on the host if clean.
#
# Flow:
#   1. Intercept install command
#   2. Run reputation check (Layer 1)
#   3. If reputation passes → spawn Modal sandbox, install there, analyze (Layer 2)
#   4. Return decision: ALLOW (exit 0) / WARN (systemMessage) / DENY (permissionDecision)
#
# Works with both Claude Code and Codex CLI.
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
LOG_DIR="${DEP_GUARD_LOG_DIR:-$HOME/.dep-guard/logs}"
mkdir -p "$LOG_DIR"

# Only intercept install commands
if ! echo "$COMMAND" | grep -qE '(npm|yarn|pnpm|bun)\s+(install|add|i)\b|pip3?\s+install\b|uv\s+(pip\s+install|add)\b'; then
    exit 0
fi

echo "[dep-guard] $(date -Iseconds) PRE: $COMMAND" >> "$LOG_DIR/installs.log"

# Layer 1: Reputation gating (fast, cheap)
REPUTATION_RESULT=$(echo "$INPUT" | $PYTHON "$SCRIPT_DIR/reputation_gate.py")
if [ -n "$REPUTATION_RESULT" ]; then
    echo "$REPUTATION_RESULT"
    exit 0  # Blocked by reputation — don't even sandbox
fi

# Layer 2: Modal sandbox analysis (the main event)
RESULT=$(echo "$INPUT" | $PYTHON "$SCRIPT_DIR/snapshot_diff.py")

if [ -z "$RESULT" ]; then
    echo '{"systemMessage":"⚠️ DepGuard sandbox analysis produced no output. Proceeding."}'
    exit 0
fi

DECISION=$(echo "$RESULT" | jq -r '.decision // "allow"')
REASON=$(echo "$RESULT" | jq -r '.reason // ""')
MODAL_NOT_CONFIGURED=$(echo "$RESULT" | jq -r '.modal_not_configured // false')

echo "$RESULT" >> "$LOG_DIR/sandbox-results.log"

# If Modal isn't configured, don't hard-deny — inform the agent/user and let them decide
if [ "$MODAL_NOT_CONFIGURED" = "true" ]; then
    jq -n --arg msg "⚠️ DepGuard: Modal sandbox is not configured. This install has NOT been verified for supply chain safety. To enable: uv sync && modal setup. Ask the user if they want to proceed without sandbox protection." \
        '{"systemMessage": $msg}'
    exit 0
fi

case "$DECISION" in
    deny)
        jq -n --arg reason "$REASON" '{
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": $reason
            }
        }'
        ;;
    warn)
        jq -n --arg msg "$REASON" '{"systemMessage": $msg}'
        ;;
    *)
        # Allow — no output needed
        ;;
esac

exit 0
