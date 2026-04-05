#!/usr/bin/env python3
"""
Step 5: The Composed Pipeline — PreToolUse only.

Wires all layers together into a single entry point:

  1. Parse the install command
  2. Check reputation via Socket.dev — score, malware flags, safe version suggestion
  3. Run install in Modal sandbox with sb.watch() — behavioral analysis
  4. Return decision: ALLOW / WARN / DENY
  5. Write forensic audit log

What's new vs Step 4:
  - Adds reputation gating (Step 2) as a fast first check
  - If reputation blocks, suggests a safe version to use instead
  - Fail-safe parsing: unrecognized install commands still get sandboxed
  - Structured audit logging with full pipeline trace
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

from reputation_gate import (
    parse_install_command, check_socket_score, get_safe_version, SCORE_THRESHOLD
)
from sandbox_runtime import run_in_sandbox

LOG_DIR = Path(os.environ.get(
    "DEP_GUARD_LOG_DIR",
    str(Path.home() / ".dep-guard" / "logs"),
))


def main():
    from progress import DepGuardProgress

    input_data = json.load(sys.stdin)
    command = input_data.get("tool_input", {}).get("command", "")
    session_id = input_data.get("session_id", "unknown_{}".format(os.getpid()))
    cwd = input_data.get("cwd", os.getcwd())
    log_dir = str(LOG_DIR)

    progress = DepGuardProgress("pipeline", log_dir)
    packages = parse_install_command(command)
    pkg_names = [p["name"] for p in packages] if packages else ["(unparsed)"]
    progress.info("Pipeline: {}".format(", ".join(pkg_names)))

    ecosystem = "npm" if any(pm in command for pm in ["npm", "yarn", "pnpm", "bun"]) else "pypi"

    if not packages:
        progress.warn("Could not parse packages — running sandbox anyway (fail-safe)")

    # --- Layer 1: Reputation gating (fast, cheap) ---
    blocked = []
    warnings = []
    if not os.environ.get("SOCKET_API_TOKEN", ""):
        progress.warn("SOCKET_API_TOKEN not set — skipping reputation check, relying on sandbox only")
    with progress.status("Layer 1: Checking reputation via Socket.dev..."):
        for pkg in packages:
            result = check_socket_score(pkg["ecosystem"], pkg["name"], pkg["version"])

            if result.get("error"):
                warnings.append("{}: {}".format(pkg["name"], result["error"]))
                continue

            if result.get("is_malware"):
                safe_ver = get_safe_version(pkg["ecosystem"], pkg["name"])
                detail = "{}: MALWARE".format(pkg["name"])
                if result.get("malware_detail"):
                    detail += " — {}".format(result["malware_detail"][:100])
                if safe_ver:
                    detail += "\n    Safe version: {}@{}".format(pkg["name"], safe_ver)
                blocked.append(detail)
            elif result.get("critical_issues", 0) > 0:
                safe_ver = get_safe_version(pkg["ecosystem"], pkg["name"])
                detail = "{}: {} critical issue(s), score {}/100".format(
                    pkg["name"], result["critical_issues"], result.get("score", "?"))
                if safe_ver:
                    detail += "\n    Safe version: {}@{}".format(pkg["name"], safe_ver)
                blocked.append(detail)
            elif result.get("score") is not None and result["score"] < SCORE_THRESHOLD:
                blocked.append("{}: score {}/{} threshold".format(
                    pkg["name"], result["score"], SCORE_THRESHOLD
                ))

    if blocked:
        progress.error("Layer 1: Blocked — {}".format(blocked[0].split("\n")[0]))
        reason = "Dependency Guard blocked install:\n" + "\n".join(
            "  - {}".format(b) for b in blocked
        )
        output = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        }
        json.dump(output, sys.stdout)
        progress.result("deny")
        _write_audit(session_id, command, packages, "denied_reputation", {}, progress._start)
        sys.exit(0)

    progress.done("Layer 1: Reputation passed")

    # --- Layer 2: Modal sandbox analysis ---
    sandbox_result = run_in_sandbox(command, cwd, ecosystem)
    decision = sandbox_result.get("decision", "allow")
    reason = sandbox_result.get("reason", "")

    # If Modal isn't configured, check if we have ANY protection
    if sandbox_result.get("modal_not_configured"):
        has_socket = bool(os.environ.get("SOCKET_API_TOKEN", ""))
        if not has_socket:
            # No reputation AND no sandbox = zero protection → hard deny
            progress.error("No SOCKET_API_TOKEN and no Modal — zero protection")
            output = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": (
                        "DepGuard: No API tokens configured.\n"
                        "Cannot verify package safety. Add these to your shell profile (~/.zshrc):\n"
                        "  export SOCKET_API_TOKEN=\"your-token\"   # free at https://socket.dev\n"
                        "  export MODAL_TOKEN_ID=\"your-id\"        # from https://modal.com\n"
                        "  export MODAL_TOKEN_SECRET=\"your-secret\"\n\n"
                        "Then restart your terminal."
                    ),
                }
            }
            json.dump(output, sys.stdout)
            progress.result("deny", "No protection configured")
            _write_audit(session_id, command, packages, "no_protection", {}, progress._start)
            sys.exit(0)
        else:
            # Has reputation but no sandbox — warn, reputation already ran above
            msg = (
                "DepGuard: Modal sandbox is not configured. "
                "Reputation check passed but behavioral analysis was skipped. "
                "To enable sandbox, add to ~/.zshrc: export MODAL_TOKEN_ID=\"...\" and MODAL_TOKEN_SECRET=\"...\". Get tokens at https://modal.com"
            )
            json.dump({"systemMessage": msg}, sys.stdout)
            progress.result("warn", "Modal not configured, reputation-only mode")
            _write_audit(session_id, command, packages, "reputation_only", {}, progress._start)
            sys.exit(0)

    # --- Output decision ---
    # If sandbox denied or warned, suggest a safe version to close the loop
    if decision in ("deny", "warn") and packages:
        for pkg in packages:
            safe_ver = get_safe_version(pkg["ecosystem"], pkg["name"])
            if safe_ver and safe_ver != pkg["version"]:
                reason += "\n\nSuggested safe version: {}@{}".format(pkg["name"], safe_ver)
            elif safe_ver and safe_ver == pkg["version"]:
                reason += "\n\nWarning: the latest version ({}) is the one flagged. Do not install this package.".format(safe_ver)
            else:
                reason += "\n\nNo known safe version found. Do not install this package."
            break

    summary = sandbox_result.get("summary", "")

    progress.result(decision)
    if decision == "deny":
        output = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason + ("\n\n" + summary if summary else ""),
            }
        }
        json.dump(output, sys.stdout)
    elif decision == "warn":
        json.dump({"systemMessage": summary or reason}, sys.stdout)
    else:
        # ALLOW — still return the summary so the agent knows what was checked
        if summary:
            json.dump({"systemMessage": summary}, sys.stdout)

    # --- Audit log ---
    _write_audit(session_id, command, packages, decision, sandbox_result, progress._start)
    sys.exit(0)


def _write_audit(session_id, command, packages, decision, sandbox_result=None, start=0):
    """Write structured audit log."""
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    audit_file = LOG_DIR / "audit_{}_{}.json".format(session_id, int(time.time()))
    audit_file.write_text(json.dumps({
        "timestamp": time.time(),
        "elapsed_seconds": round(time.monotonic() - start, 1),
        "command": command,
        "packages": [p["name"] for p in packages] if packages else ["unknown"],
        "decision": decision,
        "sandbox_signals": len(sandbox_result.get("signals", [])) if sandbox_result else 0,
        "sandbox_elapsed": sandbox_result.get("elapsed_seconds") if sandbox_result else None,
    }, indent=2))


if __name__ == "__main__":
    main()
