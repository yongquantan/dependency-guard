"""
Shared progress display for DepGuard hooks.

Uses Rich for animated spinners and colored output. All output goes to
stderr so stdout stays clean for JSON consumed by the hook framework.

Uses time.monotonic() for elapsed time — immune to system clock changes.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import Optional

try:
    from rich.console import Console
    HAS_RICH = True
except ImportError:
    HAS_RICH = False


class DepGuardProgress:
    """Progress display with Rich spinners and monotonic timing."""

    def __init__(self, step_name: str, log_dir: Optional[str] = None):
        self.step_name = step_name
        self._start = time.monotonic()
        self._lap = self._start

        if HAS_RICH:
            self.console = Console(stderr=True)
        else:
            self.console = None

        # Optional file logging (plain text, no ANSI)
        self._log_file = None
        if log_dir:
            log_path = Path(log_dir)
            log_path.mkdir(parents=True, exist_ok=True)
            self._log_file = open(log_path / "progress.log", "a")

    def status(self, msg: str):
        """
        Context manager for an animated spinner.

        Usage:
            with progress.status("Connecting to Modal..."):
                do_something_slow()
        """
        self._write_log(msg)
        if self.console:
            return self.console.status("[bold cyan]{}".format(msg), spinner="dots")
        return _NoopContext(msg)

    def done(self, msg: str):
        """Print a checkmark with elapsed time since last done/start."""
        elapsed = time.monotonic() - self._lap
        self._lap = time.monotonic()
        text = "{} ({:.1f}s)".format(msg, elapsed)
        self._write_log("OK: " + text)
        if self.console:
            self.console.print("[green]✓[/green] {} [dim]({:.1f}s)[/dim]".format(msg, elapsed))
        else:
            sys.stderr.write("[dep-guard] OK: {}\n".format(text))

    def info(self, msg: str):
        """Print an info message."""
        self._write_log(msg)
        if self.console:
            self.console.print("[dim]  {}[/dim]".format(msg))
        else:
            sys.stderr.write("[dep-guard] {}\n".format(msg))

    def warn(self, msg: str):
        """Print a warning."""
        self._write_log("WARN: " + msg)
        if self.console:
            self.console.print("[yellow]⚠[/yellow] {}".format(msg))
        else:
            sys.stderr.write("[dep-guard] WARN: {}\n".format(msg))

    def error(self, msg: str):
        """Print an error."""
        self._write_log("ERROR: " + msg)
        if self.console:
            self.console.print("[red]✗[/red] {}".format(msg))
        else:
            sys.stderr.write("[dep-guard] ERROR: {}\n".format(msg))

    def result(self, decision: str, msg: str = ""):
        """Print the final decision with total elapsed time."""
        total = time.monotonic() - self._start
        suffix = " — {}".format(msg) if msg else ""
        self._write_log("RESULT: {} ({:.1f}s total){}".format(decision.upper(), total, suffix))

        if not self.console:
            sys.stderr.write("[dep-guard] {} ({:.1f}s total){}\n".format(
                decision.upper(), total, suffix))
            return

        colors = {"allow": "bold green", "warn": "bold yellow", "deny": "bold red"}
        icons = {"allow": "✓", "warn": "⚠", "deny": "✗"}
        color = colors.get(decision, "bold white")
        icon = icons.get(decision, "?")
        self.console.print("[{}]{} {}[/{}] {} [dim]({:.1f}s total)[/dim]".format(
            color, icon, decision.upper(), color, suffix, total))

    def _write_log(self, msg: str):
        if self._log_file:
            self._log_file.write("[{:.3f}] {}\n".format(
                time.monotonic() - self._start, msg))
            self._log_file.flush()

    def close(self):
        if self._log_file:
            self._log_file.close()


class _NoopContext:
    """Fallback context manager when Rich is not available."""
    def __init__(self, msg: str):
        sys.stderr.write("[dep-guard] {}...\n".format(msg))
        sys.stderr.flush()
    def __enter__(self):
        return self
    def __exit__(self, *args):
        pass
    def update(self, msg: str):
        sys.stderr.write("[dep-guard] {}...\n".format(msg))
        sys.stderr.flush()
