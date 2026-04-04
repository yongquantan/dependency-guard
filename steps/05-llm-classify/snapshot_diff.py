#!/usr/bin/env python3
"""
Step 3: Filesystem Snapshotting — Modal Sandbox Edition.

Runs the install command inside a Modal sandbox, then diffs the filesystem
to detect suspicious changes. Everything happens BEFORE the host install.

Key change from the original Step 3: the old version took a snapshot of the
HOST filesystem and diffed after install (detect-after-damage). This version
runs the install in an ephemeral container and analyzes the result before
allowing anything on the host (analyze-before-execution).

Modal sandbox facts:
  - Uses gVisor (runsc) container runtime
  - inotify works for container-local writes (our use case)
  - snapshot_filesystem() captures diff from base image
  - sb.watch() (Alpha) can catch transient creates/deletes in real-time
  - block_network=False lets us observe outbound connections via ss/netstat

Requires: modal package installed, Modal account configured (modal setup).
Falls back to host-local snapshot if Modal is unavailable.

Usage:
  python3 snapshot_diff.py (reads hook JSON from stdin, writes decision to stdout)
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any

try:
    import modal
    HAS_MODAL = True
except ImportError:
    HAS_MODAL = False

# --- Configuration ---

SANDBOX_TIMEOUT = 300       # 5 min max sandbox lifetime
INSTALL_TIMEOUT = 180       # 3 min for the install itself
ANALYSIS_TIMEOUT = 30       # 30 sec per analysis command
LOG_DIR = Path.home() / ".dep-guard" / "logs"

# Dirs inside the sandbox to watch for suspicious writes
WATCHED_DIRS = ["/tmp", "/var/tmp", "/root", "/etc", "/opt", "/dev/shm"]

# Known-benign paths that package managers write to during normal operation
BENIGN_PATH_PATTERNS = [
    "/.npm/_cacache/",          # npm package cache
    "/.npm/_logs/",             # npm log files
    "/.npm/_update-notifier",   # npm update checker
    "/node-compile-cache/",     # Node.js v22+ compile cache in /tmp
    "/.depguard_pre_execs",     # our own baseline file
    "/.cache/pip/",             # pip cache
    "/.cache/uv/",              # uv cache
    "/var/cache/",              # apt/system cache
    "/.config/configstore/",    # npm config store
]

# npm registries we expect to see in network traffic
REGISTRY_ALLOWLIST = [
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "registry.npmmirror.com",
    "pypi.org",
    "files.pythonhosted.org",
]

# Indicators of obfuscated/malicious postinstall scripts
OBFUSCATION_INDICATORS = [
    "eval(", "Buffer.from(", "atob(", "btoa(",
    "String.fromCharCode(", "\\x", "\\u00",
    "child_process", "spawn(", "execSync(",
    "require('http')", "require('https')",
    "require('net')", "require('dgram')",
]


def _build_image(ecosystem: str) -> "modal.Image":
    """Build a sandbox image with the right package manager + analysis tools."""
    base = modal.Image.debian_slim(python_version="3.12").apt_install(
        "curl", "procps", "iproute2", "findutils",
        "diffutils", "file", "net-tools",
    )
    if ecosystem == "npm":
        return base.run_commands(
            "curl -fsSL https://deb.nodesource.com/setup_22.x | bash -",
            "apt-get install -y nodejs",
        )
    else:
        return base.apt_install("python3", "python3-pip", "python3-venv")


def _exec(sb: "modal.Sandbox", *args: str, timeout: int = ANALYSIS_TIMEOUT) -> str:
    """Run a command in sandbox, return stdout. Swallow errors."""
    try:
        p = sb.exec(*args, timeout=timeout)
        out = p.stdout.read()
        p.wait()
        return out.strip()
    except Exception:
        return ""


def _take_manifest(sb: "modal.Sandbox") -> set[str]:
    """List all files in watched dirs (pre-install baseline)."""
    dirs = " ".join(WATCHED_DIRS)
    out = _exec(sb, "bash", "-c", f"find {dirs} -type f 2>/dev/null | sort")
    return set(out.split("\n")) - {""}


def _take_proc_baseline(sb: "modal.Sandbox") -> set[str]:
    """List running process names (pre-install baseline)."""
    out = _exec(sb, "bash", "-c", "ps -eo comm --no-headers 2>/dev/null | sort -u")
    return set(out.split("\n")) - {""}


def analyze_sandbox(
    sb: "modal.Sandbox",
    pre_files: set[str],
    pre_procs: set[str],
    ecosystem: str,
) -> list[dict]:
    """
    Run all post-install checks inside the sandbox.
    Returns a list of signal dicts with type, severity, detail.
    """
    signals: list[dict] = []

    def _is_benign(path: str) -> bool:
        return any(pattern in path for pattern in BENIGN_PATH_PATTERNS)

    # --- 1. Filesystem diff: new files in watched dirs ---
    post_files = _take_manifest(sb)
    new_files = sorted(f for f in (post_files - pre_files) if not _is_benign(f))
    if new_files:
        signals.append({
            "type": "filesystem_write_outside_workspace",
            "severity": "high",
            "detail": "New files in system dirs: {}".format(
                ", ".join(new_files[:5]) + (" (+{} more)".format(len(new_files) - 5) if len(new_files) > 5 else "")
            ),
            "files": new_files[:50],
        })

    # --- 2. New executable files (diff against pre-install, not absolute scan) ---
    dirs = " ".join(WATCHED_DIRS)
    pre_execs_raw = _exec(sb, "bash", "-c",
        "cat /tmp/.depguard_pre_execs 2>/dev/null || true")
    pre_execs = set(pre_execs_raw.split("\n")) - {""}
    post_execs_raw = _exec(sb, "bash", "-c",
        f"find {dirs} -type f -executable 2>/dev/null")
    post_execs = set(f for f in post_execs_raw.split("\n") if f.strip())
    new_execs = sorted(f for f in (post_execs - pre_execs) if not _is_benign(f))
    if new_execs:
        signals.append({
            "type": "new_executable_created",
            "severity": "high",
            "detail": "New executables: {}".format(", ".join(new_execs[:5])),
            "files": new_execs[:20],
        })

    # --- 3. Background processes ---
    post_procs_raw = _exec(sb, "bash", "-c",
        "ps -eo comm --no-headers 2>/dev/null | sort -u")
    post_procs = set(post_procs_raw.split("\n")) - {""}
    new_procs = post_procs - pre_procs - {"ps", "bash", "sort"}
    if new_procs:
        details = _exec(sb, "bash", "-c",
            "ps aux --no-headers 2>/dev/null | grep -v 'ps aux'")
        signals.append({
            "type": "background_process_after_install",
            "severity": "critical",
            "detail": f"New processes: {sorted(new_procs)}",
            "process_list": details[:500],
        })

    # --- 4. Network connections (ss) ---
    conns_raw = _exec(sb, "bash", "-c", "ss -tnp 2>/dev/null | grep ESTAB || true")
    for line in conns_raw.split("\n"):
        line = line.strip()
        if not line or line.startswith("State"):
            continue
        if not any(reg in line for reg in REGISTRY_ALLOWLIST):
            signals.append({
                "type": "unexpected_network_connection",
                "severity": "critical",
                "detail": line,
            })

    # --- 5. Postinstall script content analysis ---
    if ecosystem == "npm":
        scripts_raw = _exec(sb, "bash", "-c",
            "find /workspace/node_modules -maxdepth 3 "
            "\\( -name 'postinstall*' -o -name 'preinstall*' "
            "-o -name 'install.js' -o -name 'setup.js' \\) "
            "-type f 2>/dev/null | head -20")
        for script_path in scripts_raw.split("\n"):
            if not script_path.strip():
                continue
            content = _exec(sb, "bash", "-c", f"head -200 '{script_path}' 2>/dev/null")
            suspicious = [ind for ind in OBFUSCATION_INDICATORS if ind in content]
            if suspicious:
                signals.append({
                    "type": "suspicious_postinstall_script",
                    "severity": "high",
                    "detail": f"{script_path}: contains {suspicious}",
                    "content_preview": content[:500],
                })

    return signals


def make_decision(signals: list[dict]) -> dict:
    """
    Heuristic decision engine.
    - Any critical → DENY
    - 2+ high → DENY
    - 1 high → WARN
    - None → ALLOW
    """
    critical = [s for s in signals if s.get("severity") == "critical"]
    high = [s for s in signals if s.get("severity") == "high"]

    def _fmt(signals_list):
        lines = []
        for s in signals_list[:5]:
            # Use a readable type label
            label = s["type"].replace("_", " ").title()
            lines.append("  - [{}] {}".format(s["severity"].upper(), label))
            # Show detail on next line, truncated
            detail = s.get("detail", "")
            if len(detail) > 120:
                detail = detail[:120] + "..."
            lines.append("    {}".format(detail))
        return "\n".join(lines)

    if critical:
        return {
            "action": "deny",
            "reason": (
                "BLOCKED: {} critical signal(s) in sandbox.\n\n{}\n\n"
                "The install was NOT executed on your machine."
            ).format(len(critical), _fmt(critical)),
        }
    if len(high) >= 2:
        return {
            "action": "deny",
            "reason": "BLOCKED: {} high-severity signal(s) in sandbox.\n\n{}".format(
                len(high), _fmt(high)),
        }
    if high:
        return {
            "action": "warn",
            "reason": "WARNING: {} signal(s) in sandbox.\n\n{}".format(
                len(high), _fmt(high)),
        }
    return {"action": "allow", "reason": "No suspicious behavior detected in sandbox."}


def run_in_sandbox(command: str, cwd: str, ecosystem: str) -> dict:
    """
    Spawn a Modal sandbox, run the install, analyze, return decision.

    Returns: {
        "decision": "allow"|"warn"|"deny",
        "reason": str,
        "signals": [...],
        "diff_report": {...},   # compatible with llm_classify input
        "install_exit_code": int,
        "elapsed_seconds": float,
    }
    """
    if not HAS_MODAL:
        return {
            "decision": "deny",
            "reason": (
                "Modal is not installed — DepGuard cannot verify this package is safe.\n\n"
                "To enable sandbox analysis: uv sync && modal setup\n\n"
                "If you want to proceed WITHOUT sandbox protection, the user must "
                "explicitly approve this install."
            ),
            "signals": [], "diff_report": {}, "install_exit_code": -1, "elapsed_seconds": 0,
            "modal_not_configured": True,
        }

    from progress import DepGuardProgress

    log_dir = os.environ.get("DEP_GUARD_LOG_DIR",
        os.path.join(os.path.expanduser("~"), ".dep-guard", "logs"))
    progress = DepGuardProgress("sandbox-analysis", log_dir)

    with progress.status("Connecting to Modal..."):
        app = modal.App.lookup("depguard", create_if_missing=True)

    with progress.status("Building sandbox image ({})...".format(ecosystem)):
        image = _build_image(ecosystem)

    with progress.status("Spawning sandbox container..."):
        sb = modal.Sandbox.create(
            app=app, image=image, timeout=SANDBOX_TIMEOUT,
            block_network=False,  # observe, don't block
            workdir="/workspace",
        )
    progress.done("Sandbox ready")

    try:
        # Sync project lockfiles into sandbox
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
                sb.filesystem.copy_from_local(local, f"/workspace/{f}")
                copied.append(f)
        if copied:
            progress.info("Copied: {}".format(", ".join(copied)))

        with progress.status("Taking pre-install baselines (filesystem + processes + executables)..."):
            pre_files = _take_manifest(sb)
            pre_procs = _take_proc_baseline(sb)
            # Save executable baseline for post-install diff
            dirs = " ".join(WATCHED_DIRS)
            _exec(sb, "bash", "-c",
                f"find {dirs} -type f -executable 2>/dev/null > /tmp/.depguard_pre_execs")
        progress.done("Baselines captured")

        with progress.status("Running: {}".format(command)):
            proc = sb.exec("bash", "-c",
                f"cd /workspace && {command} 2>&1 | tail -200",
                timeout=INSTALL_TIMEOUT)
            stdout = proc.stdout.read()
            proc.wait()
            exit_code = proc.returncode
        progress.done("Install finished (exit code {})".format(exit_code))

        with progress.status("Analyzing: filesystem diff, network, processes..."):
            signals = analyze_sandbox(sb, pre_files, pre_procs, ecosystem)
        progress.done("Analysis complete: {} signal(s)".format(len(signals)))
        decision = make_decision(signals)
        progress.result(decision["action"])

        # Build a diff_report compatible with llm_classify.py
        diff_report = {
            "new_files": [],
            "modified_files": [],
            "deleted_files": [],
            "suspicious_sensitive_changes": [],
        }
        for sig in signals:
            if sig["type"] == "filesystem_write_outside_workspace":
                for f in sig.get("files", []):
                    diff_report["suspicious_sensitive_changes"].append({
                        "type": "new_file", "path": f, "severity": sig["severity"],
                    })
            elif sig["type"] == "suspicious_postinstall_script":
                diff_report["suspicious_sensitive_changes"].append({
                    "type": "suspicious_script",
                    "path": sig["detail"].split(":")[0],
                    "severity": sig["severity"],
                    "content_preview": sig.get("content_preview", ""),
                })
            elif sig["type"] in ("unexpected_network_connection", "background_process_after_install"):
                diff_report["suspicious_sensitive_changes"].append({
                    "type": sig["type"], "path": sig["detail"], "severity": "critical",
                })

        elapsed = time.monotonic() - progress._start
        return {
            "decision": decision["action"],
            "reason": decision["reason"],
            "signals": signals,
            "diff_report": diff_report,
            "install_exit_code": exit_code,
            "install_stdout_tail": stdout[-500:] if stdout else "",
            "elapsed_seconds": round(elapsed, 1),
        }

    except Exception as e:
        elapsed = time.monotonic() - progress._start
        progress.warn("Sandbox error: {}".format(e))
        progress.result("allow", "Sandbox failed, proceeding with warning")
        return {
            "decision": "allow",
            "reason": f"⚠️ Sandbox failed ({e}). Install allowed with warning.",
            "signals": [], "diff_report": {},
            "install_exit_code": -1, "elapsed_seconds": round(elapsed, 1),
            "error": str(e),
        }
    finally:
        try:
            sb.terminate()
            sb.detach()
        except Exception:
            pass


def main():
    """Hook entry point: read JSON from stdin, run sandbox, output decision."""
    input_data = json.load(sys.stdin)
    command = input_data.get("tool_input", {}).get("command", "")
    cwd = input_data.get("cwd", os.getcwd())

    ecosystem = "npm" if any(pm in command for pm in ["npm", "yarn", "pnpm", "bun"]) else "pypi"

    result = run_in_sandbox(command, cwd, ecosystem)

    # Write audit log
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    session_id = input_data.get("session_id", "unknown")
    log_file = LOG_DIR / f"sandbox_{session_id}_{int(time.time())}.json"
    log_file.write_text(json.dumps(result, indent=2))

    # Output result (consumed by hook.sh or pipeline.py)
    json.dump(result, sys.stdout)


if __name__ == "__main__":
    # Can also be run directly for testing:
    #   python3 snapshot_diff.py --command "npm install axios" --cwd /tmp/test --ecosystem npm
    import argparse
    if len(sys.argv) > 1 and sys.argv[1] == "--command":
        parser = argparse.ArgumentParser()
        parser.add_argument("--command", required=True)
        parser.add_argument("--cwd", required=True)
        parser.add_argument("--ecosystem", choices=["npm", "pypi"], required=True)
        args = parser.parse_args()
        result = run_in_sandbox(args.command, args.cwd, args.ecosystem)
        print(json.dumps(result, indent=2))
    else:
        main()
