#!/usr/bin/env python3
"""Collect and normalize sandbox signals."""
from __future__ import annotations

from typing import Callable

from models import SandboxArtifacts

# Known-benign paths that package managers write to during normal operation.
BENIGN_PATH_PATTERNS = [
    "/.npm",
    "/node-compile-cache",
    "/vscode-ripgrep-cache",
    "/.cache/pip",
    "/.cache/uv",
    "/var/cache/",
    "/.config/configstore",
    "/.depguard_exit",
]

REGISTRY_ALLOWLIST = [
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "registry.npmmirror.com",
    "pypi.org",
    "files.pythonhosted.org",
]

OBFUSCATION_INDICATORS = [
    "eval(", "Buffer.from(", "atob(", "btoa(",
    "String.fromCharCode(", "\\x", "\\u00",
    "child_process", "spawn(", "execSync(",
    "require('http')", "require('https')",
    "require('net')", "require('dgram')",
]

INFRA_PROCS = {
    "ps", "bash", "sort", "sleep", "dumb-init", "modal-daemon",
    "cat", "sh", "tail", "head", "find", "ss", "grep",
    "npm", "node", "pip", "pip3", "python", "python3", "uv", "yarn", "pnpm", "bun",
}


def is_benign_path(path: str) -> bool:
    """Check if a file path is known-benign (package manager cache, etc.)."""
    return any(pattern in path for pattern in BENIGN_PATH_PATTERNS)


def analyze_watch_events(events: list[tuple[str, str]]) -> list[dict]:
    """Convert file watcher events into normalized signals."""
    signals = []
    created = set()
    deleted = set()

    for path, event_type in events:
        if is_benign_path(path):
            continue
        if event_type == "Create":
            created.add(path)
        elif event_type == "Delete":
            deleted.add(path)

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


def find_orphan_processes(pre_procs: set[str], post_procs: set[str]) -> set[str]:
    """Return post-install processes that do not belong to known infrastructure."""
    orphans = set()
    for proc in (post_procs - pre_procs - INFRA_PROCS):
        if proc.startswith("npm ") or proc.startswith("pip ") or proc.startswith("node "):
            continue
        orphans.add(proc)
    return orphans


def collect_process_signals(
    pre_procs: set[str],
    post_procs: set[str],
    process_details: str,
) -> tuple[list[dict], set[str]]:
    """Collect process-based signals from pre/post install process snapshots."""
    orphans = find_orphan_processes(pre_procs, post_procs)
    if not orphans:
        return [], set()

    return ([{
        "type": "background_process_after_install",
        "severity": "critical",
        "detail": "Orphaned processes: {}".format(sorted(orphans)),
        "process_list": process_details[:500],
    }], orphans)


def collect_network_signals(exec_fn: Callable[..., str]) -> list[dict]:
    """Inspect live network connections for unexpected destinations."""
    signals = []
    conns_raw = exec_fn("bash", "-c", "ss -tnp 2>/dev/null | grep -E 'ESTAB|SYN-SENT' || true")
    for line in conns_raw.split("\n"):
        line = line.strip()
        if not line or line.startswith("State"):
            continue
        if not any(registry in line for registry in REGISTRY_ALLOWLIST):
            signals.append({
                "type": "unexpected_network_connection",
                "severity": "critical",
                "detail": line[:120],
            })
    return signals


def collect_script_signals(ecosystem: str, exec_fn: Callable[..., str]) -> list[dict]:
    """Inspect install scripts for suspicious patterns."""
    signals = []
    if ecosystem != "npm":
        return signals

    scripts_raw = exec_fn(
        "bash", "-c",
        "find /workspace/node_modules -maxdepth 3 "
        "\\( -name 'postinstall*' -o -name 'preinstall*' "
        "-o -name 'install.js' -o -name 'setup.js' \\) "
        "-type f 2>/dev/null | head -20"
    )
    for script_path in scripts_raw.split("\n"):
        if not script_path.strip():
            continue
        content = exec_fn("bash", "-c", "head -200 '{}' 2>/dev/null".format(script_path))
        suspicious = [indicator for indicator in OBFUSCATION_INDICATORS if indicator in content]
        if suspicious:
            signals.append({
                "type": "suspicious_postinstall_script",
                "severity": "high",
                "detail": "{}: contains {}".format(script_path, suspicious),
                "content_preview": content[:500],
            })
    return signals


def collect_timeout_signals(
    timed_out: bool,
    killed_early: bool,
    orphans: set[str],
    max_timeout: int,
) -> list[dict]:
    """Turn execution-state anomalies into normalized signals."""
    signals = []
    if killed_early:
        signals.append({
            "type": "suspicious_activity_during_install",
            "severity": "critical",
            "detail": "Install killed early — suspicious file activity detected before completion",
        })

    if timed_out:
        severity = "critical" if orphans else "high"
        detail = (
            "Install did not complete within {}s AND suspicious processes found".format(max_timeout)
            if orphans else
            "Install did not complete within {}s (may be a large package)".format(max_timeout)
        )
        signals.append({
            "type": "install_timeout",
            "severity": severity,
            "detail": detail,
        })
    return signals


def collect_signals(
    artifacts: SandboxArtifacts,
    ecosystem: str,
    exec_fn: Callable[..., str],
    process_signals: list[dict] | None = None,
    orphans: set[str] | None = None,
    max_timeout: int = 60,
) -> list[dict]:
    """Collect all signals from sandbox artifacts and live post-install inspection."""
    signals = []
    signals.extend(analyze_watch_events(artifacts.watch_events))
    signals.extend(collect_network_signals(exec_fn))
    signals.extend(collect_script_signals(ecosystem, exec_fn))
    signals.extend(process_signals or [])
    signals.extend(collect_timeout_signals(
        artifacts.timed_out,
        artifacts.killed_early,
        orphans or set(),
        max_timeout,
    ))
    return signals

