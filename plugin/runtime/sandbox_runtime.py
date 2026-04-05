#!/usr/bin/env python3
"""
Sandbox runtime for behavioral dependency analysis.

Runs the install command inside a Modal sandbox with real-time filesystem
monitoring via sb.watch(), plus post-install network/process/script analysis.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path

from decision_engine import build_summary, make_decision
from models import SandboxArtifacts
from signal_collection import (
    collect_process_signals,
    collect_signals,
    is_benign_path,
)

try:
    import modal
    HAS_MODAL = True
except ImportError:
    HAS_MODAL = False

SANDBOX_TIMEOUT = 90
INSTALL_TIMEOUT = 60
ANALYSIS_TIMEOUT = 30
LOG_DIR = Path.home() / ".dep-guard" / "logs"
WATCHED_DIRS = ["/tmp", "/var/tmp", "/root", "/etc", "/opt", "/dev/shm"]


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
    return base.apt_install("python3", "python3-pip", "python3-venv")


def _exec(sb: "modal.Sandbox", *args: str, timeout: int = ANALYSIS_TIMEOUT) -> str:
    """Run a command in the sandbox and return stdout, swallowing sandbox errors."""
    try:
        proc = sb.exec(*args, timeout=timeout)
        out = proc.stdout.read()
        proc.wait()
        return out.strip()
    except Exception:
        return ""


def _take_proc_baseline(sb: "modal.Sandbox") -> set[str]:
    """List running process names for pre/post-install comparison."""
    out = _exec(sb, "bash", "-c", "ps -eo comm --no-headers 2>/dev/null | sort -u")
    return set(out.split("\n")) - {""}


def cleanup_processes(sb: "modal.Sandbox") -> None:
    """Kill remaining non-infrastructure processes before post-install analysis."""
    _exec(
        sb, "bash", "-c",
        "kill -9 $(ps -eo pid,comm --no-headers | "
        "grep -v -E 'dumb-init|modal-daemon|sleep 172800|bash|ps|kill|grep' | "
        "awk '{print $1}') 2>/dev/null || true",
        timeout=5,
    )


class FileWatcher:
    """Collect sb.watch() file events in background threads while the install runs."""

    def __init__(self, sb: "modal.Sandbox"):
        self.sb = sb
        self.events: list[tuple[str, str]] = []
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._lock = threading.Lock()

    def start(self) -> None:
        for watch_dir in WATCHED_DIRS:
            thread = threading.Thread(
                target=self._watch_dir,
                args=(watch_dir,),
                daemon=True,
            )
            thread.start()
            self._threads.append(thread)

    def stop(self) -> list[tuple[str, str]]:
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=2)
        return self.events

    def _watch_dir(self, path: str) -> None:
        try:
            for event in self.sb.watch(path=path, recursive=True):
                if self._stop.is_set():
                    break
                if event.type.value in ("Create", "Modify", "Delete"):
                    for event_path in event.paths:
                        with self._lock:
                            self.events.append((event_path, event.type.value))
        except Exception:
            pass


def run_in_sandbox(command: str, cwd: str, ecosystem: str) -> dict:
    """Spawn a Modal sandbox, analyze the install, and return a decision payload."""
    if not HAS_MODAL:
        return {
            "decision": "deny",
            "reason": (
                "Modal is not installed — DepGuard cannot verify this package is safe.\n\n"
                "To enable sandbox analysis: uv sync && modal setup\n\n"
                "If you want to proceed WITHOUT sandbox protection, the user must "
                "explicitly approve this install."
            ),
            "signals": [],
            "diff_report": {},
            "install_exit_code": -1,
            "elapsed_seconds": 0,
            "modal_not_configured": True,
        }

    from progress import DepGuardProgress

    log_dir = os.environ.get(
        "DEP_GUARD_LOG_DIR",
        os.path.join(os.path.expanduser("~"), ".dep-guard", "logs"),
    )
    progress = DepGuardProgress("sandbox-analysis", log_dir)

    with progress.status("Connecting to Modal..."):
        app = modal.App.lookup("depguard", create_if_missing=True)

    with progress.status("Building sandbox image ({})...".format(ecosystem)):
        image = _build_image(ecosystem)

    with progress.status("Spawning sandbox container..."):
        sb = modal.Sandbox.create(
            app=app,
            image=image,
            timeout=SANDBOX_TIMEOUT,
            block_network=False,
            workdir="/workspace",
        )
    progress.done("Sandbox ready")

    try:
        lockfiles = {
            "npm": ["package.json", "package-lock.json", "yarn.lock",
                    "pnpm-lock.yaml", ".npmrc", ".nvmrc"],
            "pypi": ["requirements.txt", "pyproject.toml", "setup.py",
                     "setup.cfg", "Pipfile", "Pipfile.lock"],
        }
        copied = []
        for filename in lockfiles.get(ecosystem, []):
            local = os.path.join(cwd, filename)
            if os.path.exists(local):
                sb.filesystem.copy_from_local(local, "/workspace/{}".format(filename))
                copied.append(filename)
        if copied:
            progress.info("Copied: {}".format(", ".join(copied)))

        with progress.status("Starting file watchers..."):
            pre_procs = _take_proc_baseline(sb)
            watcher = FileWatcher(sb)
            watcher.start()
        progress.done("Watchers active on {} dirs".format(len(WATCHED_DIRS)))

        initial_timeout = 30
        max_timeout = INSTALL_TIMEOUT
        check_interval = 5

        sb.exec(
            "bash", "-c",
            "cd /workspace && {} >/dev/null 2>&1; echo $? > /tmp/.depguard_exit".format(command),
            timeout=max_timeout + 10,
        )

        install_start = time.monotonic()
        exit_code = None
        killed_early = False

        with progress.status("Running: {}".format(command)):
            while True:
                elapsed_install = time.monotonic() - install_start

                result_str = _exec(
                    sb, "bash", "-c", "cat /tmp/.depguard_exit 2>/dev/null || true", timeout=5
                )
                if result_str.strip().isdigit():
                    exit_code = int(result_str.strip())
                    break

                current_events = list(watcher.events)
                suspicious_now = [
                    (path, event_type)
                    for path, event_type in current_events
                    if not is_benign_path(path) and event_type in ("Create", "Modify")
                ]
                if suspicious_now and elapsed_install > 10:
                    progress.warn(
                        "Suspicious activity detected at {:.0f}s — killing install".format(
                            elapsed_install
                        )
                    )
                    killed_early = True
                    break

                if elapsed_install >= initial_timeout:
                    if not current_events or all(is_benign_path(path) for path, _ in current_events):
                        if elapsed_install >= max_timeout:
                            break
                        progress.info(
                            "Large package — extending timeout ({:.0f}s/{:.0f}s)".format(
                                elapsed_install, max_timeout
                            )
                        )
                    else:
                        break

                time.sleep(check_interval)

        timed_out = exit_code is None and not killed_early
        if killed_early:
            progress.error("Install killed — suspicious activity detected")
        elif timed_out:
            progress.error("Install exceeded {:.0f}s time limit".format(max_timeout))
        else:
            progress.done("Install finished (exit code {})".format(exit_code))

        post_procs = _take_proc_baseline(sb)
        process_details = _exec(sb, "bash", "-c", "ps aux --no-headers 2>/dev/null | grep -v 'ps aux'")
        process_signals, orphans = collect_process_signals(pre_procs, post_procs, process_details)
        if orphans:
            progress.warn("Orphaned processes found: {}, killing...".format(sorted(orphans)))

        cleanup_processes(sb)
        time.sleep(1)

        watch_events = watcher.stop()
        progress.info("{} file events captured".format(len(watch_events)))

        elapsed = time.monotonic() - progress._start
        artifacts = SandboxArtifacts(
            watch_events=watch_events,
            pre_procs=pre_procs,
            exit_code=exit_code,
            elapsed_seconds=round(elapsed, 1),
            timed_out=timed_out,
            killed_early=killed_early,
        )

        with progress.status("Analyzing: file events, network, processes..."):
            signals = collect_signals(
                artifacts,
                ecosystem,
                lambda *args, timeout=ANALYSIS_TIMEOUT: _exec(sb, *args, timeout=timeout),
                process_signals=process_signals,
                orphans=orphans,
                max_timeout=max_timeout,
            )

        progress.done("Analysis complete: {} signal(s)".format(len(signals)))
        decision = make_decision(signals)
        progress.result(decision["action"])

        summary = build_summary(decision["action"], signals, artifacts, command)
        return {
            "decision": decision["action"],
            "reason": decision["reason"],
            "summary": summary,
            "signals": signals,
            "install_exit_code": exit_code if exit_code is not None else -1,
            "elapsed_seconds": artifacts.elapsed_seconds,
        }
    except Exception as exc:
        elapsed = time.monotonic() - progress._start
        progress.warn("Sandbox error: {}".format(exc))
        progress.result("allow", "Sandbox failed, proceeding with warning")
        return {
            "decision": "allow",
            "reason": "Sandbox failed ({}). Install allowed with warning.".format(exc),
            "summary": "DepGuard sandbox error: {}. Install allowed without verification.".format(exc),
            "signals": [],
            "install_exit_code": -1,
            "elapsed_seconds": round(elapsed, 1),
            "error": str(exc),
        }
    finally:
        try:
            sb.terminate()
            sb.detach()
        except Exception:
            pass


def main() -> None:
    """Hook entry point: read JSON from stdin, run sandbox, output decision."""
    input_data = json.load(sys.stdin)
    command = input_data.get("tool_input", {}).get("command", "")
    cwd = input_data.get("cwd", os.getcwd())
    ecosystem = "npm" if any(pm in command for pm in ["npm", "yarn", "pnpm", "bun"]) else "pypi"

    result = run_in_sandbox(command, cwd, ecosystem)

    log_dir = Path(os.environ.get("DEP_GUARD_LOG_DIR", str(LOG_DIR)))
    log_dir.mkdir(parents=True, exist_ok=True)
    session_id = input_data.get("session_id", "unknown")
    log_file = log_dir / "sandbox_{}_{}.json".format(session_id, int(time.time()))
    log_file.write_text(json.dumps(result, indent=2))

    json.dump(result, sys.stdout)


if __name__ == "__main__":
    main()
