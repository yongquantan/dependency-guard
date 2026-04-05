#!/usr/bin/env python3
"""Shared data models for sandbox analysis."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class SandboxArtifacts:
    """Raw observations captured during sandbox execution."""

    watch_events: list[tuple[str, str]]
    pre_procs: set[str]
    exit_code: int | None
    elapsed_seconds: float
    timed_out: bool
    killed_early: bool

