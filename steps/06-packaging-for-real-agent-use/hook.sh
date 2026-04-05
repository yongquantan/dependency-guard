#!/usr/bin/env bash
# Step 6: Packaging for real agent use
# Thin wrapper around the packaged launcher in plugin/bin/dep-guard.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

exec bash "$REPO_ROOT/plugin/bin/dep-guard"
