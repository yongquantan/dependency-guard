#!/usr/bin/env python3
"""Policy and human-readable summaries for sandbox findings."""
from __future__ import annotations

from models import SandboxArtifacts


def _format_signal_block(signals: list[dict]) -> str:
    """Format a short list of signals for human review."""
    lines = []
    for signal in signals[:5]:
        label = signal["type"].replace("_", " ").title()
        lines.append("  - [{}] {}".format(signal["severity"].upper(), label))
        detail = signal.get("detail", "")
        if len(detail) > 120:
            detail = detail[:120] + "..."
        lines.append("    {}".format(detail))
    return "\n".join(lines)


def make_decision(signals: list[dict]) -> dict:
    """
    Heuristic decision engine.
    - Any critical -> DENY
    - 2+ high -> DENY
    - 1 high -> WARN
    - None -> ALLOW
    """
    critical = [s for s in signals if s.get("severity") == "critical"]
    high = [s for s in signals if s.get("severity") == "high"]

    if critical:
        return {
            "action": "deny",
            "reason": (
                "BLOCKED: {} critical signal(s) in sandbox.\n\n{}\n\n"
                "The install was NOT executed on your machine."
            ).format(len(critical), _format_signal_block(critical)),
        }
    if len(high) >= 2:
        return {
            "action": "deny",
            "reason": "BLOCKED: {} high-severity signal(s) in sandbox.\n\n{}".format(
                len(high), _format_signal_block(high)
            ),
        }
    if high:
        return {
            "action": "warn",
            "reason": "WARNING: {} signal(s) in sandbox.\n\n{}".format(
                len(high), _format_signal_block(high)
            ),
        }
    return {"action": "allow", "reason": "No suspicious behavior detected in sandbox."}


def build_summary(
    decision: str,
    signals: list[dict],
    artifacts: SandboxArtifacts,
    command: str,
) -> str:
    """
    Build a structured human-readable summary of the sandbox analysis.
    This is what the agent and user see — the sandbox is ephemeral,
    so this summary is the only record of what was checked.
    """
    lines = []
    lines.append("DepGuard Sandbox Analysis")
    lines.append("  Command: {}".format(command))
    lines.append("  Elapsed: {:.1f}s".format(artifacts.elapsed_seconds))
    lines.append(
        "  Install exit code: {}".format(
            artifacts.exit_code if artifacts.exit_code is not None else "timed out"
        )
    )
    lines.append("  File events monitored: {}".format(len(artifacts.watch_events)))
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
        for signal in signals:
            label = signal["type"].replace("_", " ").title()
            lines.append("  - [{}] {}".format(signal["severity"].upper(), label))
            detail = signal.get("detail", "")
            if detail:
                if len(detail) > 150:
                    detail = detail[:150] + "..."
                lines.append("    {}".format(detail))

    return "\n".join(lines)

