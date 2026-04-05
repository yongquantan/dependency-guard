#!/usr/bin/env bash
# Step 4: Sandbox Behavioral Analysis
#
# PreToolUse ONLY. Runs the install in a Modal sandbox with full behavioral
# analysis: filesystem diff, network monitoring, process checking.
#
# No reputation check here — that's Step 2's job. This step focuses purely
# on behavioral signals from the sandbox.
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

# Sandbox behavioral analysis (no reputation check — that's Step 2)
RESULT=$(echo "$INPUT" | $PYTHON "$SCRIPT_DIR/snapshot_diff.py")

if [ -z "$RESULT" ]; then
    echo '{"systemMessage":"⚠️ DepGuard sandbox analysis produced no output. Proceeding."}'
    exit 0
fi

DECISION=$(echo "$RESULT" | jq -r '.decision // "allow"')
REASON=$(echo "$RESULT" | jq -r '.reason // ""')
SUMMARY=$(echo "$RESULT" | jq -r '.summary // ""')
MODAL_NOT_CONFIGURED=$(echo "$RESULT" | jq -r '.modal_not_configured // false')

echo "$RESULT" >> "$LOG_DIR/sandbox-results.log"

# If Modal isn't configured, inform the agent/user and let them decide
if [ "$MODAL_NOT_CONFIGURED" = "true" ]; then
    jq -n --arg msg "DepGuard: Modal sandbox is not configured. This install has NOT been verified for supply chain safety. To enable: uv sync && modal setup. Ask the user if they want to proceed without sandbox protection." \
        '{"systemMessage": $msg}'
    exit 0
fi

# Always return the summary to the agent — the sandbox is ephemeral,
# so this is the only record of what was analyzed.
case "$DECISION" in
    deny)
        jq -n --arg reason "$REASON" --arg summary "$SUMMARY" '{
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": ($reason + "\n\n" + $summary)
            }
        }'
        ;;
    warn)
        jq -n --arg summary "$SUMMARY" '{"systemMessage": $summary}'
        ;;
    *)
        # ALLOW — still return the summary so the agent knows what was checked
        jq -n --arg summary "$SUMMARY" '{"systemMessage": $summary}'
        ;;
esac

exit 0
