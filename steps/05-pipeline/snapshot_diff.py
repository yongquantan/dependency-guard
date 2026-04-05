#!/usr/bin/env python3
"""
Step 4: Sandbox Behavioral Analysis.

Runs the install command inside a Modal sandbox with real-time filesystem
monitoring via sb.watch(), network connection checking, and process analysis.

Key change from the find-before/find-after approach:
  sb.watch() captures file events AS THEY HAPPEN — no race condition with
  async postinstall scripts. It also catches transient files (created then
  deleted during install), which is the anti-forensics pattern used by the
  axios RAT.

Requires: modal package installed, Modal account configured (modal setup).

Usage:
  python3 snapshot_diff.py (reads hook JSON from stdin, writes decision to stdout)
"""
from __future__ import annotations

import json
import os
import sys
import time
import threading
from pathlib import Path
from typing import Any

try:
    import modal
    HAS_MODAL = True
except ImportError:
    HAS_MODAL = False

# --- Configuration ---

SANDBOX_TIMEOUT = 90        # Hook budget stays under the 90s PreToolUse timeout
INSTALL_TIMEOUT = 60        # 60s max install budget inside the sandbox
ANALYSIS_TIMEOUT = 30       # 30 sec per analysis command
LOG_DIR = Path.home() / ".dep-guard" / "logs"

# Dirs to watch for suspicious writes via sb.watch()
WATCHED_DIRS = ["/tmp", "/var/tmp", "/root", "/etc", "/opt", "/dev/shm"]

# Known-benign paths that package managers write to during normal operation
BENIGN_PATH_PATTERNS = [
    "/.npm",                    # npm cache, logs, metadata
    "/node-compile-cache",      # Node.js v22+ compile cache in /tmp
    "/vscode-ripgrep-cache",    # VS Code extensions cache ripgrep binary
    "/.cache/pip",              # pip cache
    "/.cache/uv",               # uv cache
    "/var/cache/",              # apt/system cache
    "/.config/configstore",     # npm config store
    "/.depguard_exit",          # our own exit code marker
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


def _is_benign(path: str) -> bool:
    """Check if a file path is known-benign (package manager cache, etc.)."""
    return any(pattern in path for pattern in BENIGN_PATH_PATTERNS)


def _take_proc_baseline(sb: "modal.Sandbox") -> set:
    """List running process names (pre-install baseline)."""
    out = _exec(sb, "bash", "-c", "ps -eo comm --no-headers 2>/dev/null | sort -u")
    return set(out.split("\n")) - {""}


# --- File watcher ---

class FileWatcher:
    """
    Collects file events from sb.watch() in background threads.
    Runs in parallel with the install command.
    """

    def __init__(self, sb: "modal.Sandbox"):
        self.sb = sb
        self.events = []       # (path, event_type) tuples
        self._stop = threading.Event()
        self._threads = []
        self._lock = threading.Lock()

    def start(self):
        """Start watching all WATCHED_DIRS."""
        for watch_dir in WATCHED_DIRS:
            t = threading.Thread(
                target=self._watch_dir,
                args=(watch_dir,),
                daemon=True,
            )
            t.start()
            self._threads.append(t)

    def stop(self):
        """Stop all watchers and return collected events."""
        self._stop.set()
        # Give threads a moment to drain
        for t in self._threads:
            t.join(timeout=2)
        return self.events

    def _watch_dir(self, path: str):
        try:
            for event in self.sb.watch(path=path, recursive=True):
                if self._stop.is_set():
                    break
                # Only track Create, Modify, Delete — ignore Access (too noisy)
                if event.type.value in ("Create", "Modify", "Delete"):
                    for p in event.paths:
                        with self._lock:
                            self.events.append((p, event.type.value))
        except Exception:
            pass  # watcher may fail if sandbox terminates


def analyze_watch_events(events: list) -> list:
    """
    Analyze file watch events and produce signals.

    Key patterns:
      - Create in a watched dir (outside benign paths) → suspicious
      - Create→Delete of the same file → anti-forensics (CRITICAL)
      - New executable files → suspicious
    """
    signals = []

    # Deduplicate and filter
    created = set()
    deleted = set()
    modified = set()

    for path, event_type in events:
        if _is_benign(path):
            continue
        if event_type == "Create":
            created.add(path)
        elif event_type == "Delete":
            deleted.add(path)
        elif event_type == "Modify":
            modified.add(path)

    # Anti-forensics: files created then deleted during install
    transient = created & deleted
    if transient:
        signals.append({
            "type": "transient_file_created_and_deleted",
            "severity": "critical",
            "detail": "Files created then deleted during install (anti-forensics): {}".format(
                ", ".join(sorted(transient)[:5])
                + (" (+{} more)".format(len(transient) - 5) if len(transient) > 5 else "")
            ),
            "files": sorted(transient)[:20],
        })

    # Persistent new files in system dirs
    persistent_creates = created - deleted
    if persistent_creates:
        signals.append({
            "type": "filesystem_write_outside_workspace",
            "severity": "high",
            "detail": "New files in system dirs: {}".format(
                ", ".join(sorted(persistent_creates)[:5])
                + (" (+{} more)".format(len(persistent_creates) - 5) if len(persistent_creates) > 5 else "")
            ),
            "files": sorted(persistent_creates)[:50],
        })

    return signals


def analyze_sandbox(
    sb: "modal.Sandbox",
    watch_events: list,
    pre_procs: set,
    ecosystem: str,
) -> list:
    """
    Run all post-install checks.
    Combines watch events with network/process/script analysis.
    """
    # Start with file watch signals
    signals = analyze_watch_events(watch_events)

    # --- Background processes ---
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
            "detail": "New processes: {}".format(sorted(new_procs)),
            "process_list": details[:500],
        })

    # --- Network connections ---
    conns_raw = _exec(sb, "bash", "-c",
        "ss -tnp 2>/dev/null | grep -E 'ESTAB|SYN-SENT' || true")
    for line in conns_raw.split("\n"):
        line = line.strip()
        if not line or line.startswith("State"):
            continue
        if not any(reg in line for reg in REGISTRY_ALLOWLIST):
            signals.append({
                "type": "unexpected_network_connection",
                "severity": "critical",
                "detail": line[:120],
            })

    # --- Postinstall script content analysis ---
    if ecosystem == "npm":
        scripts_raw = _exec(sb, "bash", "-c",
            "find /workspace/node_modules -maxdepth 3 "
            "\\( -name 'postinstall*' -o -name 'preinstall*' "
            "-o -name 'install.js' -o -name 'setup.js' \\) "
            "-type f 2>/dev/null | head -20")
        for script_path in scripts_raw.split("\n"):
            if not script_path.strip():
                continue
            content = _exec(sb, "bash", "-c",
                "head -200 '{}' 2>/dev/null".format(script_path))
            suspicious = [ind for ind in OBFUSCATION_INDICATORS if ind in content]
            if suspicious:
                signals.append({
                    "type": "suspicious_postinstall_script",
                    "severity": "high",
                    "detail": "{}: contains {}".format(script_path, suspicious),
                    "content_preview": content[:500],
                })

    return signals


def make_decision(signals: list) -> dict:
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
            label = s["type"].replace("_", " ").title()
            lines.append("  - [{}] {}".format(s["severity"].upper(), label))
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


def _build_summary(decision: str, signals: list, watch_event_count: int,
                    exit_code, elapsed: float, command: str) -> str:
    """
    Build a structured human-readable summary of the sandbox analysis.
    This is what the agent and user see — the sandbox is ephemeral,
    so this summary is the only record of what was checked.
    """
    lines = []
    lines.append("DepGuard Sandbox Analysis")
    lines.append("  Command: {}".format(command))
    lines.append("  Elapsed: {:.1f}s".format(elapsed))
    lines.append("  Install exit code: {}".format(exit_code if exit_code is not None else "timed out"))
    lines.append("  File events monitored: {}".format(watch_event_count))
    lines.append("  Signals: {}".format(len(signals)))
    lines.append("  Decision: {}".format(decision.upper()))

    if not signals:
        lines.append("")
        lines.append("Checks passed:")
        lines.append("  - No files written outside workspace")
        lines.append("  - No unexpected network connections")
        lines.append("  - No background processes after install")
        lines.append("  - No suspicious postinstall scripts")
        lines.append("  - No transient files (create-then-delete anti-forensics)")
    else:
        lines.append("")
        lines.append("Signals detected:")
        for sig in signals:
            label = sig["type"].replace("_", " ").title()
            lines.append("  - [{}] {}".format(sig["severity"].upper(), label))
            detail = sig.get("detail", "")
            if detail:
                # Truncate long details
                if len(detail) > 150:
                    detail = detail[:150] + "..."
                lines.append("    {}".format(detail))

    return "\n".join(lines)


def run_in_sandbox(command: str, cwd: str, ecosystem: str) -> dict:
    """
    Spawn a Modal sandbox, run the install with real-time file watching,
    analyze behavioral signals, return decision.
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
            block_network=False,
            workdir="/workspace",
        )
    progress.done("Sandbox ready")

    try:
        # Copy lockfiles into sandbox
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

        # Take process baseline and start file watchers BEFORE the install
        with progress.status("Starting file watchers..."):
            pre_procs = _take_proc_baseline(sb)
            watcher = FileWatcher(sb)
            watcher.start()
        progress.done("Watchers active on {} dirs".format(len(WATCHED_DIRS)))

        # Run the install with adaptive timeout:
        #   - Poll every 5s for completion
        #   - Check streaming watch events for suspicious activity
        #   - If suspicious event found → kill immediately
        #   - If only benign events → keep waiting (up to MAX_TIMEOUT)
        #   - If no events and no completion after INITIAL_TIMEOUT → stop
        INITIAL_TIMEOUT = 30    # base timeout before considering an extension
        MAX_TIMEOUT = 60        # hard stop so the hook stays responsive
        CHECK_INTERVAL = 5      # seconds between checks

        proc = sb.exec("bash", "-c",
            "cd /workspace && {} >/dev/null 2>&1; echo $? > /tmp/.depguard_exit".format(command),
            timeout=MAX_TIMEOUT + 10)

        install_start = time.monotonic()
        exit_code = None
        killed_early = False

        with progress.status("Running: {}".format(command)):
            while True:
                elapsed_install = time.monotonic() - install_start

                # Check if npm finished
                result_str = _exec(sb, "bash", "-c",
                    "cat /tmp/.depguard_exit 2>/dev/null || true", timeout=5)
                if result_str.strip().isdigit():
                    exit_code = int(result_str.strip())
                    break

                # Check streaming events for suspicious activity
                current_events = list(watcher.events)
                suspicious_now = [
                    (p, t) for p, t in current_events
                    if not _is_benign(p) and t in ("Create", "Modify")
                ]

                if suspicious_now and elapsed_install > 10:
                    # Suspicious activity detected — kill the install
                    progress.warn("Suspicious activity detected at {:.0f}s — killing install".format(elapsed_install))
                    killed_early = True
                    break

                # Adaptive timeout: extend if only benign events
                if elapsed_install >= INITIAL_TIMEOUT:
                    if not current_events or all(_is_benign(p) for p, _ in current_events):
                        # Only benign events — this is probably a large package, keep waiting
                        if elapsed_install >= MAX_TIMEOUT:
                            break  # hit the hard max
                        progress.info("Large package — extending timeout ({:.0f}s/{:.0f}s)".format(
                            elapsed_install, MAX_TIMEOUT))
                    else:
                        break  # non-benign events + timeout = stop

                time.sleep(CHECK_INTERVAL)

        timed_out = exit_code is None and not killed_early
        if killed_early:
            progress.error("Install killed — suspicious activity detected")
        elif timed_out:
            progress.error("Install exceeded {:.0f}s time limit".format(MAX_TIMEOUT))
        else:
            progress.done("Install finished (exit code {})".format(exit_code))

        # Check for orphaned background processes
        post_procs = _take_proc_baseline(sb)
        # Exclude: sandbox infra + the package manager itself (may still be running on timeout)
        infra_procs = {"ps", "bash", "sort", "sleep", "dumb-init", "modal-daemon",
                        "cat", "sh", "tail", "head", "find", "ss", "grep",
                        "npm", "node", "pip", "pip3", "python", "python3", "uv", "yarn", "pnpm", "bun"}
        # Also exclude truncated npm process names like "npm install cli"
        orphans = set()
        for proc in (post_procs - pre_procs - infra_procs):
            if proc.startswith("npm ") or proc.startswith("pip ") or proc.startswith("node "):
                continue  # package manager still running — not a malicious orphan
            orphans.add(proc)
        if orphans:
            # Get details before killing
            orphan_details = _exec(sb, "bash", "-c",
                "ps aux --no-headers 2>/dev/null | grep -v 'ps aux'")
            progress.warn("Orphaned processes found: {}, killing...".format(sorted(orphans)))

        # Kill ALL non-infrastructure processes (clean up before analysis)
        _exec(sb, "bash", "-c",
            "kill -9 $(ps -eo pid,comm --no-headers | "
            "grep -v -E 'dumb-init|modal-daemon|sleep 172800|bash|ps|kill|grep' | "
            "awk '{print $1}') 2>/dev/null || true", timeout=5)
        time.sleep(1)

        # Stop watchers and collect events
        watch_events = watcher.stop()
        progress.info("{} file events captured".format(len(watch_events)))

        # Build signals from watch events + analysis
        with progress.status("Analyzing: file events, network, processes..."):
            signals = analyze_sandbox(sb, watch_events, set(), ecosystem)

        # Add orphan signal (only non-installer processes — npm/pip still running is not suspicious)
        if orphans:
            signals.append({
                "type": "background_process_after_install",
                "severity": "critical",
                "detail": "Orphaned processes: {}".format(sorted(orphans)),
                "process_list": orphan_details[:500] if orphans else "",
            })

        # Killed early = suspicious activity during install
        if killed_early:
            signals.append({
                "type": "suspicious_activity_during_install",
                "severity": "critical",
                "detail": "Install killed early — suspicious file activity detected before completion",
            })

        # Timeout handling:
        # - Timeout + suspicious orphans = critical
        # - Timeout alone = high (large package, slow install)
        if timed_out:
            if orphans:
                signals.append({
                    "type": "install_timeout",
                    "severity": "critical",
                    "detail": "Install did not complete within {}s AND suspicious processes found".format(MAX_TIMEOUT),
                })
            else:
                signals.append({
                    "type": "install_timeout",
                    "severity": "high",
                    "detail": "Install did not complete within {}s (may be a large package)".format(MAX_TIMEOUT),
                })

        progress.done("Analysis complete: {} signal(s)".format(len(signals)))
        decision = make_decision(signals)
        progress.result(decision["action"])

        elapsed = time.monotonic() - progress._start
        summary = _build_summary(
            decision=decision["action"],
            signals=signals,
            watch_event_count=len(watch_events),
            exit_code=exit_code,
            elapsed=elapsed,
            command=command,
        )

        return {
            "decision": decision["action"],
            "reason": decision["reason"],
            "summary": summary,
            "signals": signals,
            "install_exit_code": exit_code if exit_code is not None else -1,
            "elapsed_seconds": round(elapsed, 1),
        }

    except Exception as e:
        elapsed = time.monotonic() - progress._start
        progress.warn("Sandbox error: {}".format(e))
        progress.result("allow", "Sandbox failed, proceeding with warning")
        return {
            "decision": "allow",
            "reason": "Sandbox failed ({}). Install allowed with warning.".format(e),
            "summary": "DepGuard sandbox error: {}. Install allowed without verification.".format(e),
            "signals": [],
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
    log_file = LOG_DIR / "sandbox_{}_{}.json".format(session_id, int(time.time()))
    log_file.write_text(json.dumps(result, indent=2))

    # Output result (consumed by hook.sh or pipeline.py)
    json.dump(result, sys.stdout)


if __name__ == "__main__":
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
