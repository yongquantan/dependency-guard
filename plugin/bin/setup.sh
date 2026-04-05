#!/usr/bin/env bash
# First-run setup for DepGuard plugin.
# Called by SessionStart hook. Installs Python deps into the persistent
# plugin data directory so they survive plugin updates.
#
# Only runs if .venv doesn't exist yet — subsequent sessions skip this.
set -euo pipefail

PLUGIN_ROOT="${CLAUDE_PLUGIN_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
DATA_DIR="${CLAUDE_PLUGIN_DATA:-$HOME/.dep-guard}"

# Check if already set up
if [ -d "$DATA_DIR/.venv" ]; then
    exit 0
fi

echo "[dep-guard] First-run setup — installing dependencies..." >&2

# Create data dir
mkdir -p "$DATA_DIR"

# Install Python deps from the plugin's pyproject.toml into the data dir
if command -v uv &>/dev/null; then
    cd "$PLUGIN_ROOT"
    uv venv "$DATA_DIR/.venv"
    VIRTUAL_ENV="$DATA_DIR/.venv" uv pip install modal
    echo "[dep-guard] Dependencies installed via uv." >&2
elif command -v pip3 &>/dev/null; then
    python3 -m venv "$DATA_DIR/.venv"
    "$DATA_DIR/.venv/bin/pip" install modal
    echo "[dep-guard] Dependencies installed via pip." >&2
else
    echo "[dep-guard] ERROR: Neither uv nor pip3 found. Install uv: https://docs.astral.sh/uv/" >&2
    exit 1
fi

# Check Modal auth
if "$DATA_DIR/.venv/bin/python3" -c "import modal; modal.App.lookup('depguard-test', create_if_missing=True)" 2>/dev/null; then
    echo "[dep-guard] Modal authenticated." >&2
else
    echo "[dep-guard] Modal not authenticated. Run: modal setup" >&2
    echo "[dep-guard] Or set MODAL_TOKEN_ID and MODAL_TOKEN_SECRET in plugin config." >&2
fi

echo "[dep-guard] Setup complete." >&2
