#!/usr/bin/env python3
"""
Tests for Modal Sandbox decision engine (Step 03).

Tests the analysis logic WITHOUT requiring Modal credentials.
Uses mock sandbox outputs to verify decision-making.

Run with: python3 -m pytest tests/test_sandbox.py -v
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "steps" / "04-sandbox-analysis"))

from decision_engine import make_decision


class TestMakeDecision:
    """Test the decision engine with various signal combinations."""

    def test_no_signals_allows(self):
        result = make_decision([])
        assert result["action"] == "allow"

    def test_single_high_warns(self):
        signals = [
            {"type": "filesystem_write_outside_workspace", "severity": "high", "detail": "wrote to /tmp/foo"}
        ]
        result = make_decision(signals)
        assert result["action"] == "warn"

    def test_two_high_denies(self):
        signals = [
            {"type": "filesystem_write_outside_workspace", "severity": "high", "detail": "wrote to /tmp/foo"},
            {"type": "new_executable_created", "severity": "high", "detail": "/tmp/foo is executable"},
        ]
        result = make_decision(signals)
        assert result["action"] == "deny"

    def test_single_critical_denies(self):
        signals = [
            {"type": "unexpected_network_connection", "severity": "critical", "detail": "connected to evil.com:8000"}
        ]
        result = make_decision(signals)
        assert result["action"] == "deny"

    def test_critical_overrides_high(self):
        signals = [
            {"type": "filesystem_write_outside_workspace", "severity": "high", "detail": "test"},
            {"type": "background_process_after_install", "severity": "critical", "detail": "rat.py running"},
        ]
        result = make_decision(signals)
        assert result["action"] == "deny"
        assert "critical" in result["reason"].lower()

    def test_axios_attack_fixture(self):
        """Verify the decision engine correctly blocks the simulated axios attack."""
        fixture_path = Path(__file__).parent / "fixtures" / "axios-attack-signals.json"
        data = json.loads(fixture_path.read_text())
        result = make_decision(data["signals"])
        assert result["action"] == "deny"

    def test_low_severity_ignored(self):
        signals = [
            {"type": "info", "severity": "low", "detail": "something benign"},
        ]
        result = make_decision(signals)
        assert result["action"] == "allow"


class TestFixtures:
    """Validate test fixtures are well-formed."""

    def test_test_packages_loads(self):
        path = Path(__file__).parent / "fixtures" / "test-packages.json"
        data = json.loads(path.read_text())
        assert "safe_packages" in data
        assert "known_malicious_patterns" in data
        assert len(data["safe_packages"]["npm"]) >= 3
        assert len(data["known_malicious_patterns"]["npm"]) >= 2

    def test_axios_signals_fixture(self):
        path = Path(__file__).parent / "fixtures" / "axios-attack-signals.json"
        data = json.loads(path.read_text())
        assert data["decision"] == "deny"
        assert len(data["signals"]) >= 3
        # Must have at least one critical
        critical = [s for s in data["signals"] if s["severity"] == "critical"]
        assert len(critical) >= 1

    def test_all_malicious_patterns_have_signals(self):
        """Every known malicious pattern must document expected signals."""
        path = Path(__file__).parent / "fixtures" / "test-packages.json"
        data = json.loads(path.read_text())
        for ecosystem in ("npm", "pypi"):
            for pkg in data["known_malicious_patterns"].get(ecosystem, []):
                assert "signals_expected" in pkg, f"{pkg['name']} missing signals_expected"
                assert len(pkg["signals_expected"]) > 0
