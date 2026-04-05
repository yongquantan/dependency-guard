#!/usr/bin/env bash
# DepGuard plugin setup — runs on SessionStart.
# Only installs Python deps on first run. Token checks happen at
# install time (PreToolUse) — no point nagging every session.
set -euo pipefail

PLUGIN_ROOT="${CLAUDE_PLUGIN_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
DATA_DIR="${CLAUDE_PLUGIN_DATA:-$HOME/.dep-guard}"
VENV_DIR="$DATA_DIR/.venv"

# Skip if already set up
if [ -d "$VENV_DIR" ]; then
    exit 0
fi

echo "[dep-guard] First-run setup — installing dependencies..." >&2
mkdir -p "$DATA_DIR"

if command -v uv &>/dev/null; then
    uv venv "$VENV_DIR"
    VIRTUAL_ENV="$VENV_DIR" uv pip install modal
    echo "[dep-guard] Dependencies installed." >&2
elif command -v pip3 &>/dev/null; then
    python3 -m venv "$VENV_DIR"
    "$VENV_DIR/bin/pip" install modal
    echo "[dep-guard] Dependencies installed." >&2
else
    echo "[dep-guard] ERROR: Neither uv nor pip3 found. Install uv: https://docs.astral.sh/uv/" >&2
    exit 1
fi

echo "[dep-guard] Setup complete." >&2
