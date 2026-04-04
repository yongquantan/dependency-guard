#!/usr/bin/env bash
# Step 4: LLM-as-Judge Classification
# PreToolUse ONLY — like Step 3, the install runs in a Modal sandbox.
#
# What's new vs Step 3:
#   - If sandbox detects suspicious signals, feeds them + file contents
#     to an LLM (Claude) for classification before making the final decision
#   - LLM can upgrade a "warn" to a "deny" or downgrade false positives
#
# Works with both Claude Code and Codex CLI.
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
    exit 0
fi

# Layer 2: Modal sandbox analysis
SANDBOX_RESULT=$(echo "$INPUT" | $PYTHON "$SCRIPT_DIR/snapshot_diff.py")

if [ -z "$SANDBOX_RESULT" ]; then
    echo '{"systemMessage":"⚠️ DepGuard sandbox analysis produced no output. Proceeding."}'
    exit 0
fi

DECISION=$(echo "$SANDBOX_RESULT" | jq -r '.decision // "allow"')
REASON=$(echo "$SANDBOX_RESULT" | jq -r '.reason // ""')
MODAL_NOT_CONFIGURED=$(echo "$SANDBOX_RESULT" | jq -r '.modal_not_configured // false')

# If Modal isn't configured, inform the agent/user and let them decide
if [ "$MODAL_NOT_CONFIGURED" = "true" ]; then
    jq -n --arg msg "⚠️ DepGuard: Modal sandbox is not configured. This install has NOT been verified for supply chain safety. To enable: uv sync && modal setup. Ask the user if they want to proceed without sandbox protection." \
        '{"systemMessage": $msg}'
    exit 0
fi

# Layer 3: If sandbox found signals, run LLM classification for deeper analysis
HAS_SIGNALS=$(echo "$SANDBOX_RESULT" | jq -r '.signals | length')
if [ "$HAS_SIGNALS" -gt 0 ] 2>/dev/null; then
    # Extract the diff_report and pass it to llm_classify
    DIFF_REPORT=$(echo "$SANDBOX_RESULT" | jq '.diff_report')
    LLM_RESULT=$(echo "$DIFF_REPORT" | $PYTHON "$SCRIPT_DIR/llm_classify.py" \
        --package "$(echo "$COMMAND" | grep -oE '[a-zA-Z0-9@_./-]+' | tail -1)" \
        --ecosystem "$(echo "$SANDBOX_RESULT" | jq -r '.diff_report.ecosystem // "npm"')" \
       )

    if [ -n "$LLM_RESULT" ]; then
        LLM_VERDICT=$(echo "$LLM_RESULT" | jq -r '.verdict // "unknown"')
        LLM_REASONING=$(echo "$LLM_RESULT" | jq -r '.reasoning // ""')

        # LLM can override in both directions:
        #   malicious → upgrade to deny
        #   benign → downgrade deny/warn to allow (the whole point of Layer 3)
        if [ "$LLM_VERDICT" = "malicious" ] && [ "$DECISION" != "deny" ]; then
            DECISION="deny"
            REASON="$REASON\n\nLLM classification: MALICIOUS (${LLM_REASONING})"
        elif [ "$LLM_VERDICT" = "benign" ] && [ "$DECISION" != "allow" ]; then
            DECISION="allow"
            REASON="Sandbox flagged signals but LLM classified as benign: ${LLM_REASONING}"
        fi
    fi
fi

echo "$SANDBOX_RESULT" >> "$LOG_DIR/sandbox-results.log"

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
