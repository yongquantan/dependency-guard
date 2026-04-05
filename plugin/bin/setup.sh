#!/usr/bin/env bash
# First-run setup for DepGuard plugin.
# Called by SessionStart hook. Installs Python deps into the persistent
# plugin data directory so they survive plugin updates.
#
# Only runs if .venv doesn't exist yet — subsequent sessions skip this.
set -euo pipefail

PLUGIN_ROOT="${CLAUDE_PLUGIN_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
DATA_DIR="${CLAUDE_PLUGIN_DATA:-$HOME/.dep-guard}"
VENV_DIR="$DATA_DIR/.venv"

log() {
    echo "[dep-guard] $*" >&2
}

# Check if already set up
if [ -d "$VENV_DIR" ]; then
    log "Reusing existing plugin environment at $VENV_DIR."
    exit 0
fi

log "First-run setup starting."
log "Plugin root: $PLUGIN_ROOT"
log "Data dir: $DATA_DIR"
log "Installing Python dependencies for sandbox analysis..."

# Create data dir
mkdir -p "$DATA_DIR"

# Install the minimal Python dependency set into the plugin data dir
if command -v uv &>/dev/null; then
    cd "$PLUGIN_ROOT"
    uv venv "$VENV_DIR"
    VIRTUAL_ENV="$VENV_DIR" uv pip install modal
    log "Dependencies installed via uv."
elif command -v pip3 &>/dev/null; then
    python3 -m venv "$VENV_DIR"
    "$VENV_DIR/bin/pip" install modal
    log "Dependencies installed via pip."
else
    log "ERROR: Neither uv nor pip3 was found. Install uv first: https://docs.astral.sh/uv/"
    exit 1
fi

# Check Modal auth
if "$VENV_DIR/bin/python3" -c "import modal; modal.App.lookup('depguard-test', create_if_missing=True)" 2>/dev/null; then
    log "Modal authentication detected. Sandbox analysis is ready."
else
    log "Modal is not authenticated yet."
    log "Run 'modal setup' locally, or set MODAL_TOKEN_ID and MODAL_TOKEN_SECRET in plugin config."
    log "Until then, installs will fall back to reputation-only checks with a warning."
fi

log "Setup complete."
