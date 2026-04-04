#!/usr/bin/env python3
"""
Step 5: The Composed Pipeline — PreToolUse only.

Wires all layers together into a single entry point:

  1. Parse the install command
  2. Check reputation via Socket.dev (Layer 1) — fast, cheap
  3. Run install in Modal sandbox, analyze (Layer 2) — the main event
  4. If sandbox found signals, classify with LLM (Layer 3) — expensive, optional
  5. Return decision: ALLOW / WARN / DENY
  6. Write forensic audit log

What's new vs Step 4:
  - Fail-safe parsing (finding #5): if we detect an install command
    but can't parse specific packages, we still sandbox it and
    log a warning instead of silently disengaging.
  - Structured audit logging with full pipeline trace.
  - Single entry point that composes all layers cleanly.
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

from reputation_gate import parse_install_command, check_socket_score, SCORE_THRESHOLD
from snapshot_diff import run_in_sandbox
from llm_classify import classify_diff

LOG_DIR = Path.home() / ".dep-guard" / "logs"


def _log(msg):
    sys.stderr.write("[dep-guard] {}\n".format(msg))
    sys.stderr.flush()


def main():
    input_data = json.load(sys.stdin)
    command = input_data.get("tool_input", {}).get("command", "")
    session_id = input_data.get("session_id", "unknown_{}".format(os.getpid()))
    cwd = input_data.get("cwd", os.getcwd())

    start = time.time()
    packages = parse_install_command(command)
    pkg_names = [p["name"] for p in packages] if packages else ["(unparsed)"]
    _log("Pipeline started: {}".format(", ".join(pkg_names)))

    # Determine ecosystem even if specific packages weren't parsed
    ecosystem = "npm" if any(pm in command for pm in ["npm", "yarn", "pnpm", "bun"]) else "pypi"

    if not packages:
        _log("WARNING: Could not parse packages from: {}".format(command))
        _log("Running sandbox analysis anyway (fail-safe mode)")

    # --- Layer 1: Reputation gating (fast, cheap) ---
    _log("Layer 1: Checking reputation via Socket.dev...")
    blocked = []
    warnings = []
    for pkg in packages:
        result = check_socket_score(pkg["ecosystem"], pkg["name"], pkg["version"])

        if result.get("error"):
            if result.get("blocked"):
                blocked.append("{}: {}".format(pkg["name"], result["error"]))
            else:
                warnings.append("{}: {}".format(pkg["name"], result["error"]))
            continue

        if result.get("critical_alerts"):
            blocked.append("{}: {} critical alert(s)".format(
                pkg["name"], len(result["critical_alerts"])
            ))
        elif result.get("score") is not None and result["score"] < SCORE_THRESHOLD:
            blocked.append("{}: score {}/{} threshold".format(
                pkg["name"], result["score"], SCORE_THRESHOLD
            ))

    if blocked:
        _log("Layer 1: BLOCKED — {}".format("; ".join(blocked)))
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
        _write_audit(session_id, command, packages, "denied_reputation", {}, None, start)
        sys.exit(0)

    # --- Layer 2: Modal sandbox analysis (the main event) ---
    _log("Layer 1: Passed. Layer 2: Running sandbox analysis...")
    sandbox_result = run_in_sandbox(command, cwd, ecosystem)
    decision = sandbox_result.get("decision", "allow")
    reason = sandbox_result.get("reason", "")
    signals = sandbox_result.get("signals", [])
    diff_report = sandbox_result.get("diff_report", {})

    # If Modal isn't configured, inform the agent/user and let them decide
    if sandbox_result.get("modal_not_configured"):
        msg = (
            "DepGuard: Modal sandbox is not configured. "
            "This install has NOT been verified for supply chain safety. "
            "To enable: uv sync && modal setup. "
            "Ask the user if they want to proceed without sandbox protection."
        )
        json.dump({"systemMessage": msg}, sys.stdout)
        _write_audit(session_id, command, packages, "modal_not_configured", {}, None, start)
        sys.exit(0)

    # --- Layer 3: LLM classification (only if sandbox found signals) ---
    llm_verdict = None
    if signals and os.environ.get("DEP_GUARD_SKIP_LLM", "") != "1":
        _log("Layer 2: {} signal(s) found. Layer 3: Running LLM classification...".format(len(signals)))
        pkg_name = packages[0]["name"] if packages else "unknown"
        llm_verdict = classify_diff(diff_report, pkg_name, ecosystem, signals=signals)

        if llm_verdict.get("verdict") == "malicious" and decision != "deny":
            decision = "deny"
            reason += "\n\nLLM classification: MALICIOUS ({})".format(
                llm_verdict.get("reasoning", "")
            )
        elif llm_verdict.get("verdict") == "benign" and decision == "warn":
            decision = "allow"
            reason = "Sandbox flagged signals but LLM classified as benign: {}".format(
                llm_verdict.get("reasoning", "")
            )

    # --- Output decision ---
    _log("Final decision: {} ({:.1f}s total)".format(decision.upper(), time.time() - start))
    if decision == "deny":
        output = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        }
        json.dump(output, sys.stdout)
    elif decision == "warn":
        json.dump({"systemMessage": reason}, sys.stdout)
    # else: allow — no output

    # --- Audit log ---
    _write_audit(session_id, command, packages, decision, sandbox_result, llm_verdict, start)
    sys.exit(0)


def _write_audit(session_id, command, packages, decision, sandbox_result, llm_verdict, start):
    """Write structured audit log."""
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    audit_file = LOG_DIR / "audit_{}_{}.json".format(session_id, int(time.time()))
    audit_file.write_text(json.dumps({
        "timestamp": time.time(),
        "elapsed_seconds": round(time.time() - start, 1),
        "command": command,
        "packages": [p["name"] for p in packages] if packages else ["unknown"],
        "decision": decision,
        "sandbox_signals": len(sandbox_result.get("signals", [])) if sandbox_result else 0,
        "llm_verdict": llm_verdict.get("verdict") if llm_verdict else None,
        "sandbox_elapsed": sandbox_result.get("elapsed_seconds") if sandbox_result else None,
    }, indent=2))


if __name__ == "__main__":
    main()
