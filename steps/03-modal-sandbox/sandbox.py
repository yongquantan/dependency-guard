#!/usr/bin/env python3
"""
Step 3: Modal Sandbox — The Isolation Primitive.

Runs a package install command inside an ephemeral Modal sandbox
(gVisor container) and reports whether it succeeded or failed.

This is the simplest useful sandbox: no filesystem diffing, no network
monitoring, no process analysis. Just "run the install in isolation,
see if it works." Step 4 adds the actual behavioral analysis.

What you learn:
  - How to create a Modal sandbox with the right image (Node.js or Python)
  - How to copy project files (lockfiles) into the sandbox
  - How to exec commands and read their output
  - How to make allow/deny decisions based on sandbox results

Requires: modal package installed, Modal account configured (modal setup).
Falls back gracefully if Modal is unavailable.

Usage:
  echo '{"tool_input":{"command":"npm install axios"},"cwd":"/path/to/project"}' | python3 sandbox.py
"""
from __future__ import annotations

import json
import os
import sys
import time
from typing import Any, Dict

try:
    import modal
    HAS_MODAL = True
except ImportError:
    HAS_MODAL = False

SANDBOX_TIMEOUT = 300   # 5 min max sandbox lifetime
INSTALL_TIMEOUT = 180   # 3 min for the install itself


def build_image(ecosystem: str) -> "modal.Image":
    """Build a sandbox image with the right package manager."""
    base = modal.Image.debian_slim(python_version="3.12").apt_install("curl", "findutils")
    if ecosystem == "npm":
        return base.run_commands(
            "curl -fsSL https://deb.nodesource.com/setup_22.x | bash -",
            "apt-get install -y nodejs",
        )
    else:
        return base.apt_install("python3", "python3-pip", "python3-venv")


def run_in_sandbox(command: str, cwd: str, ecosystem: str) -> Dict[str, Any]:
    """
    Spawn a Modal sandbox, run the install, report pass/fail.

    Returns:
        {
            "decision": "allow" | "deny",
            "reason": str,
            "install_exit_code": int,
            "install_stdout_tail": str,
            "elapsed_seconds": float,
        }
    """
    from progress import DepGuardProgress

    log_dir = os.environ.get("DEP_GUARD_LOG_DIR",
        os.path.join(os.path.expanduser("~"), ".dep-guard", "logs"))
    progress = DepGuardProgress("sandbox", log_dir)

    if not HAS_MODAL:
        progress.error("Modal is not installed")
        progress.result("deny", "Cannot verify package safety without sandbox")
        return {
            "decision": "deny",
            "reason": (
                "Modal is not installed — DepGuard cannot verify this package is safe.\n\n"
                "To enable, add to ~/.zshrc: export MODAL_TOKEN_ID and MODAL_TOKEN_SECRET.\n"
                "Get tokens at https://modal.com\n\n"
                "If you want to proceed WITHOUT sandbox protection, the user must "
                "explicitly approve this install."
            ),
            "install_exit_code": -1,
            "elapsed_seconds": 0,
            "modal_not_configured": True,
        }

    with progress.status("Connecting to Modal..."):
        app = modal.App.lookup("depguard", create_if_missing=True)

    with progress.status("Building sandbox image ({})...".format(ecosystem)):
        image = build_image(ecosystem)

    with progress.status("Spawning sandbox container..."):
        sb = modal.Sandbox.create(
            app=app, image=image, timeout=SANDBOX_TIMEOUT,
            block_network=False,
            workdir="/workspace",
        )
    progress.done("Sandbox ready")

    try:
        # Copy project lockfiles into sandbox
        lockfiles = {
            "npm": ["package.json", "package-lock.json", "yarn.lock",
                     "pnpm-lock.yaml", ".npmrc", ".nvmrc"],
            "pypi": ["requirements.txt", "pyproject.toml", "setup.py",
                      "setup.cfg", "Pipfile", "Pipfile.lock"],
        }
        copied = []
        for f in lockfiles.get(ecosystem, []):
            local = os.path.join(cwd, f)
            if os.path.exists(local):
                sb.filesystem.copy_from_local(local, "/workspace/{}".format(f))
                copied.append(f)
        if copied:
            progress.info("Copied: {}".format(", ".join(copied)))

        with progress.status("Running: {}".format(command)):
            proc = sb.exec("bash", "-c",
                "cd /workspace && {} 2>&1 | tail -200".format(command),
                timeout=INSTALL_TIMEOUT)
            stdout = proc.stdout.read()
            proc.wait()
            exit_code = proc.returncode
        progress.done("Install finished (exit code {})".format(exit_code))

        elapsed = time.monotonic() - progress._start

        if exit_code != 0:
            progress.result("deny", "Install failed in sandbox")
            return {
                "decision": "deny",
                "reason": (
                    "Install failed in sandbox (exit code {}).\n\n"
                    "Last output:\n{}"
                ).format(exit_code, stdout[-500:] if stdout else "(no output)"),
                "install_exit_code": exit_code,
                "install_stdout_tail": stdout[-500:] if stdout else "",
                "elapsed_seconds": round(elapsed, 1),
            }

        progress.result("allow", "Install succeeded in sandbox")
        return {
            "decision": "allow",
            "reason": "Install succeeded in sandbox (exit code 0).",
            "install_exit_code": 0,
            "install_stdout_tail": stdout[-200:] if stdout else "",
            "elapsed_seconds": round(elapsed, 1),
        }

    except Exception as e:
        elapsed = time.monotonic() - progress._start
        progress.warn("Sandbox error: {}".format(e))
        progress.result("allow", "Sandbox failed, proceeding with warning")
        return {
            "decision": "allow",
            "reason": "Sandbox failed ({}). Install allowed with warning.".format(e),
            "install_exit_code": -1,
            "elapsed_seconds": round(elapsed, 1),
            "error": str(e),
        }
    finally:
        try:
            sb.terminate()
            sb.detach()
        except Exception:
            pass


def main():
    """Hook entry point: read JSON from stdin, run sandbox, output result."""
    input_data = json.load(sys.stdin)
    command = input_data.get("tool_input", {}).get("command", "")
    cwd = input_data.get("cwd", os.getcwd())

    ecosystem = "npm" if any(pm in command for pm in ["npm", "yarn", "pnpm", "bun"]) else "pypi"

    result = run_in_sandbox(command, cwd, ecosystem)
    json.dump(result, sys.stdout)


if __name__ == "__main__":
    main()
