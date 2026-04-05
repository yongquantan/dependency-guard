#!/usr/bin/env bash
# DepGuard plugin setup — runs on every SessionStart.
# 1. Installs Python deps on first run (into persistent CLAUDE_PLUGIN_DATA)
# 2. Checks for required tokens and guides user if missing
set -euo pipefail

PLUGIN_ROOT="${CLAUDE_PLUGIN_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
DATA_DIR="${CLAUDE_PLUGIN_DATA:-$HOME/.dep-guard}"
VENV_DIR="$DATA_DIR/.venv"

log() {
    echo "[dep-guard] $*" >&2
}

# --- Step 1: Install Python deps if needed ---
if [ ! -d "$VENV_DIR" ]; then
    log "First-run setup — installing dependencies..."
    mkdir -p "$DATA_DIR"

    if command -v uv &>/dev/null; then
        uv venv "$VENV_DIR"
        VIRTUAL_ENV="$VENV_DIR" uv pip install modal
        log "Dependencies installed via uv."
    elif command -v pip3 &>/dev/null; then
        python3 -m venv "$VENV_DIR"
        "$VENV_DIR/bin/pip" install modal
        log "Dependencies installed via pip."
    else
        log "ERROR: Neither uv nor pip3 found. Install uv: https://docs.astral.sh/uv/"
        exit 1
    fi
fi

# --- Step 2: Check for required tokens ---
# Tokens come from either:
#   a) userConfig (CLAUDE_PLUGIN_OPTION_*) — set via plugin config UI
#   b) Environment variables (SOCKET_API_TOKEN, MODAL_TOKEN_ID) — set in shell profile
#   c) .env file in the repo — for local development

SOCKET="${CLAUDE_PLUGIN_OPTION_SOCKET_API_TOKEN:-${SOCKET_API_TOKEN:-}}"
MODAL_ID="${CLAUDE_PLUGIN_OPTION_MODAL_TOKEN_ID:-${MODAL_TOKEN_ID:-}}"

MISSING=""
if [ -z "$SOCKET" ]; then
    MISSING="$MISSING\n  - SOCKET_API_TOKEN: Get a free token at https://socket.dev"
fi
if [ -z "$MODAL_ID" ]; then
    MISSING="$MISSING\n  - MODAL_TOKEN_ID + MODAL_TOKEN_SECRET: Run 'modal token new' at https://modal.com"
fi

if [ -n "$MISSING" ]; then
    # Output as systemMessage so the agent can inform the user
    printf '{"systemMessage":"DepGuard: missing configuration.\\n\\nSet these in your shell profile (~/.zshrc or ~/.bashrc):\\n%s\\n\\nOr reinstall the plugin to trigger the config prompt:\\n  /plugin uninstall dependency-guard@dependency-guard\\n  /plugin install dependency-guard@dependency-guard"}' "$MISSING"
fi
