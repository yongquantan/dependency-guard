#!/usr/bin/env python3
"""
Step 3: Reputation Gating (same as Step 2)

Checks package reputation via Socket.dev API before allowing install.
See steps/02-reputation-gate/reputation_gate.py for full documentation.
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
from typing import Dict, List, Optional

SCORE_THRESHOLD = int(os.environ.get("DEP_GUARD_SCORE_THRESHOLD", "60"))
SOCKET_API_TOKEN = os.environ.get("SOCKET_API_TOKEN", "")
SOCKET_API_BASE = "https://api.socket.dev/v0"

# Mode: "strict" (default) fails closed on errors; "permissive" fails open for demos.
DEP_GUARD_MODE = os.environ.get("DEP_GUARD_MODE", "strict")


def parse_install_command(command: str) -> List[Dict[str, str]]:
    """Extract ecosystem + package + version from install commands."""
    packages: List[Dict[str, str]] = []

    # npm / yarn / pnpm / bun
    npm_match = re.search(
        r'(?:npm|yarn|pnpm|bun)\s+(?:install|add|i)\s+(.*)', command
    )
    if npm_match:
        tokens = npm_match.group(1).split()
        for token in tokens:
            if token.startswith("-") or token in ("--", ".", "./"):
                continue
            name, version = _parse_npm_token(token)
            if name:
                packages.append({"ecosystem": "npm", "name": name, "version": version or "latest"})

    # pip / pip3 / uv pip install
    pip_match = re.search(r'(?:pip3?|uv\s+pip)\s+install\s+(.*)', command)
    if pip_match:
        tokens = pip_match.group(1).split()
        skip_next = False
        for token in tokens:
            if skip_next:
                skip_next = False
                continue
            if token.startswith("-"):
                if token in ("-r", "--requirement", "-c", "--constraint",
                             "-e", "--editable", "-t", "--target",
                             "--prefix", "--index-url", "--extra-index-url",
                             "-f", "--find-links"):
                    skip_next = True
                continue
            if token.startswith(("http://", "https://", "git+", "/", ".")):
                continue
            name, version = _parse_pypi_token(token)
            if name:
                packages.append({"ecosystem": "pypi", "name": name, "version": version or "latest"})

    # uv add
    uv_add_match = re.search(r'uv\s+add\s+(.*)', command)
    if uv_add_match and not pip_match:
        tokens = uv_add_match.group(1).split()
        for token in tokens:
            if token.startswith("-"):
                continue
            name, version = _parse_pypi_token(token)
            if name:
                packages.append({"ecosystem": "pypi", "name": name, "version": version or "latest"})

    return packages


def _parse_npm_token(token: str) -> tuple:
    if token.startswith("@"):
        if token.count("@") == 2:
            name, version = token.rsplit("@", 1)
            return name, version
        return token, ""
    if "@" in token:
        name, version = token.rsplit("@", 1)
        return name, version
    return token, ""


def _parse_pypi_token(token: str) -> tuple:
    name = re.sub(r'\[.*?\]', '', token)
    for sep in ("==", ">=", "<=", "~=", "!="):
        if sep in name:
            name, version = name.split(sep, 1)
            return name.strip(), version.strip()
    return name.strip(), ""


def check_socket_score(ecosystem: str, name: str, version: str) -> Dict:
    if not SOCKET_API_TOKEN:
        if DEP_GUARD_MODE == "permissive":
            return {"score": None, "error": "No SOCKET_API_TOKEN set — skipping reputation check (permissive mode)"}
        return {
            "score": 0,
            "blocked": True,
            "error": (
                "No SOCKET_API_TOKEN set — reputation check unavailable. "
                "DepGuard blocks installs when reputation data is missing (strict mode). "
                "Set SOCKET_API_TOKEN or DEP_GUARD_MODE=permissive to proceed."
            ),
        }

    url = "{}/{}/{}/{}/score".format(SOCKET_API_BASE, ecosystem, name, version)
    req = urllib.request.Request(url, headers={
        "Authorization": "Bearer {}".format(SOCKET_API_TOKEN),
        "Accept": "application/json",
    })

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
            depscore = data.get("depscore")
            score = int(depscore * 100) if depscore is not None else None
            scr = data.get("supplyChainRisk", {}).get("components", {})
            critical_count = scr.get("supplyChainRiskIssueCritical", {}).get("value", 0)
            return {"score": score, "critical_issues": critical_count}
    except urllib.error.HTTPError as e:
        if DEP_GUARD_MODE == "permissive":
            return {"score": None, "error": "HTTP {} — skipping (permissive mode)".format(e.code)}
        return {"score": 0, "blocked": True, "error": "HTTP {} — cannot verify reputation (strict mode)".format(e.code)}
    except Exception as e:
        if DEP_GUARD_MODE == "permissive":
            return {"score": None, "error": "{} — skipping (permissive mode)".format(e)}
        return {"score": 0, "blocked": True, "error": "{} — cannot verify reputation (strict mode)".format(e)}


def main():
    input_data = json.load(sys.stdin)
    command = input_data.get("tool_input", {}).get("command", "")

    packages = parse_install_command(command)
    if not packages:
        sys.exit(0)

    blocked = []
    for pkg in packages:
        result = check_socket_score(pkg["ecosystem"], pkg["name"], pkg["version"])
        if result.get("blocked"):
            blocked.append("{}: {}".format(pkg["name"], result["error"]))
        elif result.get("critical_issues", 0) > 0:
            blocked.append("{}: {} critical supply chain issue(s)".format(pkg["name"], result["critical_issues"]))
        elif result.get("score") is not None and result["score"] < SCORE_THRESHOLD:
            blocked.append("{}: score {}/{} threshold".format(pkg["name"], result["score"], SCORE_THRESHOLD))

    if blocked:
        reason = "Dependency Guard blocked install:\n" + "\n".join("  - {}".format(b) for b in blocked)
        output = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        }
        json.dump(output, sys.stdout)

    sys.exit(0)


if __name__ == "__main__":
    main()
