#!/usr/bin/env python3
"""
Tests for the Dependency Guard pipeline.

Tests the components that can be tested without external API calls:
  - Install command parsing (reputation_gate.parse_install_command)
  - Signal classification and policy decisions
  - Sandbox fallback behavior when Modal is unavailable

Run with: python3 -m pytest tests/test_pipeline.py -v
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

import pytest

# Import the packaged runtime so tests validate the shipped implementation.
sys.path.insert(0, str(Path(__file__).parent.parent / "plugin" / "runtime"))

from reputation_gate import parse_install_command, _parse_npm_token, _parse_pypi_token


# --- parse_install_command tests ---

class TestParseInstallCommand:
    """Test install command parsing covers common variants."""

    def test_npm_install_single(self):
        result = parse_install_command("npm install axios")
        assert len(result) == 1
        assert result[0] == {"ecosystem": "npm", "name": "axios", "version": "latest"}

    def test_npm_i_shorthand(self):
        result = parse_install_command("npm i axios")
        assert len(result) == 1
        assert result[0]["name"] == "axios"

    def test_npm_install_multiple(self):
        result = parse_install_command("npm install axios express lodash")
        assert len(result) == 3
        names = [p["name"] for p in result]
        assert names == ["axios", "express", "lodash"]

    def test_npm_install_with_version(self):
        result = parse_install_command("npm install axios@1.7.0")
        assert len(result) == 1
        assert result[0]["name"] == "axios"
        assert result[0]["version"] == "1.7.0"

    def test_npm_install_scoped_package(self):
        result = parse_install_command("npm install @types/node")
        assert len(result) == 1
        assert result[0]["name"] == "@types/node"
        assert result[0]["version"] == "latest"

    def test_npm_install_scoped_with_version(self):
        result = parse_install_command("npm install @types/node@20.0.0")
        assert len(result) == 1
        assert result[0]["name"] == "@types/node"
        assert result[0]["version"] == "20.0.0"

    def test_npm_install_save_dev(self):
        """Finding #5: --save-dev flag is ignored, but the package is still parsed and checked."""
        result = parse_install_command("npm install --save-dev jest")
        assert len(result) == 1
        assert result[0]["name"] == "jest"

    def test_npm_i_save_dev_shorthand(self):
        result = parse_install_command("npm i -D typescript")
        assert len(result) == 1
        assert result[0]["name"] == "typescript"

    def test_yarn_add(self):
        result = parse_install_command("yarn add react react-dom")
        assert len(result) == 2
        assert result[0]["name"] == "react"
        assert result[1]["name"] == "react-dom"

    def test_pnpm_add(self):
        result = parse_install_command("pnpm add -D vitest")
        assert len(result) == 1
        assert result[0]["name"] == "vitest"

    def test_pip_install_single(self):
        result = parse_install_command("pip install requests")
        assert len(result) == 1
        assert result[0] == {"ecosystem": "pypi", "name": "requests", "version": "latest"}

    def test_pip_install_with_version(self):
        result = parse_install_command("pip install requests==2.32.0")
        assert len(result) == 1
        assert result[0]["name"] == "requests"
        assert result[0]["version"] == "2.32.0"

    def test_pip_install_with_extras(self):
        result = parse_install_command("pip install requests[security]")
        assert len(result) == 1
        assert result[0]["name"] == "requests"

    def test_pip_install_with_extras_and_version(self):
        result = parse_install_command("pip install requests[security]==2.32.0")
        assert len(result) == 1
        assert result[0]["name"] == "requests"
        assert result[0]["version"] == "2.32.0"

    def test_pip3_install(self):
        result = parse_install_command("pip3 install boto3")
        assert len(result) == 1
        assert result[0]["name"] == "boto3"

    def test_pip_install_multiple(self):
        result = parse_install_command("pip install flask sqlalchemy jinja2")
        assert len(result) == 3

    def test_pip_install_skips_flags(self):
        """Flags like -r, --user, etc. should be recognized and skipped."""
        result = parse_install_command("pip install --user requests")
        assert len(result) == 1
        assert result[0]["name"] == "requests"

    def test_pip_install_r_skips_file(self):
        """pip install -r requirements.txt — the file arg is skipped, returns empty."""
        result = parse_install_command("pip install -r requirements.txt")
        # -r requirements.txt are both skipped (flag + value)
        assert len(result) == 0

    def test_uv_pip_install(self):
        result = parse_install_command("uv pip install httpx")
        assert len(result) == 1
        assert result[0] == {"ecosystem": "pypi", "name": "httpx", "version": "latest"}

    def test_uv_add(self):
        result = parse_install_command("uv add fastapi")
        assert len(result) == 1
        assert result[0]["name"] == "fastapi"
        assert result[0]["ecosystem"] == "pypi"

    def test_bun_add(self):
        result = parse_install_command("bun add react")
        assert len(result) == 1
        assert result[0] == {"ecosystem": "npm", "name": "react", "version": "latest"}

    def test_bun_install(self):
        result = parse_install_command("bun install axios")
        assert len(result) == 1
        assert result[0]["name"] == "axios"

    def test_bun_add_dev(self):
        result = parse_install_command("bun add -D vitest")
        assert len(result) == 1
        assert result[0]["name"] == "vitest"

    def test_not_an_install_command(self):
        result = parse_install_command("npm run build")
        assert result == []

    def test_git_url_skipped(self):
        result = parse_install_command("pip install git+https://github.com/user/repo.git")
        assert result == []

    def test_empty_command(self):
        result = parse_install_command("")
        assert result == []


# --- Token parser tests ---

class TestNpmTokenParser:
    def test_simple(self):
        assert _parse_npm_token("axios") == ("axios", "")

    def test_versioned(self):
        assert _parse_npm_token("axios@1.7.0") == ("axios", "1.7.0")

    def test_scoped(self):
        assert _parse_npm_token("@types/node") == ("@types/node", "")

    def test_scoped_versioned(self):
        assert _parse_npm_token("@types/node@20.0.0") == ("@types/node", "20.0.0")


class TestPypiTokenParser:
    def test_simple(self):
        assert _parse_pypi_token("requests") == ("requests", "")

    def test_versioned(self):
        assert _parse_pypi_token("requests==2.32.0") == ("requests", "2.32.0")

    def test_extras(self):
        assert _parse_pypi_token("requests[security]") == ("requests", "")

    def test_extras_versioned(self):
        assert _parse_pypi_token("requests[security]==2.32.0") == ("requests", "2.32.0")

    def test_gte_version(self):
        assert _parse_pypi_token("requests>=2.30") == ("requests", "2.30")


# --- Fixture loading tests ---

class TestFixtures:
    """Validate test fixtures are well-formed."""

    @pytest.fixture
    def fixtures_dir(self):
        return Path(__file__).parent / "fixtures"

    def test_benign_diff_loads(self, fixtures_dir):
        data = json.loads((fixtures_dir / "benign-diff.json").read_text())
        assert data["suspicious_sensitive_changes"] == []
        assert len(data["new_files"]) > 0

    def test_malicious_diff_loads(self, fixtures_dir):
        data = json.loads((fixtures_dir / "malicious-diff.json").read_text())
        assert len(data["suspicious_sensitive_changes"]) > 0

    def test_suspicious_diff_loads(self, fixtures_dir):
        data = json.loads((fixtures_dir / "suspicious-diff.json").read_text())
        assert len(data["suspicious_sensitive_changes"]) > 0


# --- Sandbox analysis tests ---

class TestSnapshotDiff:
    """Test the Modal sandbox analysis module."""

    def test_make_decision_no_signals(self):
        from decision_engine import make_decision
        result = make_decision([])
        assert result["action"] == "allow"

    def test_make_decision_critical_denies(self):
        from decision_engine import make_decision
        signals = [{"severity": "critical", "type": "unexpected_network_connection", "detail": "1.2.3.4"}]
        result = make_decision(signals)
        assert result["action"] == "deny"

    def test_make_decision_single_high_warns(self):
        from decision_engine import make_decision
        signals = [{"severity": "high", "type": "filesystem_write_outside_workspace", "detail": "/tmp/evil"}]
        result = make_decision(signals)
        assert result["action"] == "warn"

    def test_make_decision_two_high_denies(self):
        from decision_engine import make_decision
        signals = [
            {"severity": "high", "type": "filesystem_write_outside_workspace", "detail": "/tmp/evil"},
            {"severity": "high", "type": "new_executable_created", "detail": "/tmp/evil2"},
        ]
        result = make_decision(signals)
        assert result["action"] == "deny"

    def test_deny_without_modal(self):
        """run_in_sandbox should deny and flag modal_not_configured if modal is missing."""
        from sandbox_runtime import run_in_sandbox, HAS_MODAL
        if not HAS_MODAL:
            result = run_in_sandbox("npm install axios", "/tmp", "npm")
            assert result["decision"] == "deny"
            assert result["modal_not_configured"] is True
            assert "Modal is not installed" in result["reason"]
