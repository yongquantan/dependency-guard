#!/usr/bin/env bash
# Step 3: Modal Sandbox — The Isolation Primitive
# PreToolUse ONLY. Runs the install in an ephemeral container before
# allowing it on the host.
#
# What's new vs Step 2:
#   - Instead of installing directly on your machine, the install runs
#     inside a Modal sandbox (gVisor container) first
#   - If the install fails or crashes in the sandbox, it's blocked
#   - No analysis yet — just isolation and pass/fail (Step 4 adds analysis)
#
# This step teaches: how to use Modal sandboxes as a building block
# for safe package installation.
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

# Layer 1: Reputation gating (from Step 2)
REPUTATION_RESULT=$(echo "$INPUT" | $PYTHON "$SCRIPT_DIR/reputation_gate.py")
if [ -n "$REPUTATION_RESULT" ]; then
    echo "$REPUTATION_RESULT"
    exit 0
fi

# Layer 2: Run install in Modal sandbox
# Show progress on stderr (tee to log), capture stdout as JSON result
RESULT=$(echo "$INPUT" | $PYTHON "$SCRIPT_DIR/sandbox.py")

if [ -z "$RESULT" ]; then
    echo '{"systemMessage":"⚠️ DepGuard: Sandbox produced no output. Proceeding with caution."}'
    exit 0
fi

MODAL_NOT_CONFIGURED=$(echo "$RESULT" | jq -r '.modal_not_configured // false')
if [ "$MODAL_NOT_CONFIGURED" = "true" ]; then
    jq -n --arg msg "⚠️ DepGuard: Modal sandbox is not configured. This install has NOT been verified. To enable: uv sync && modal setup. Ask the user if they want to proceed without sandbox protection." \
        '{"systemMessage": $msg}'
    exit 0
fi

DECISION=$(echo "$RESULT" | jq -r '.decision // "allow"')
REASON=$(echo "$RESULT" | jq -r '.reason // ""')

echo "$RESULT" >> "$LOG_DIR/sandbox-results.log"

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
        ;;
esac

exit 0
