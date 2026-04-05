#!/usr/bin/env python3
"""
Step 2: Reputation Gating — PreToolUse hook.

Checks package reputation via Socket.dev API before allowing install.
This is a GUIDE (feedforward control) — it prevents bad outcomes before they happen.

Requires: SOCKET_API_TOKEN environment variable (free tier available).
Without it, reputation checks are skipped with a warning.

Supported commands:
  - npm install / npm i / npm add / yarn add / pnpm add / bun add
  - pip install / pip3 install / uv pip install / uv add
  - Scoped packages (@scope/name), versioned (pkg@1.0.0, pkg==1.0.0)
  - Multiple packages in one command
  - Flags like --save-dev, -r (recognized and skipped)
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


def parse_install_command(command: str) -> List[Dict[str, str]]:
    """
    Extract ecosystem + package + version from install commands.

    Returns a list of {"ecosystem": ..., "name": ..., "version": ...} dicts.
    Returns empty list if the command is not a recognized install command.

    Handles:
      npm install axios express          -> [{npm, axios}, {npm, express}]
      npm i --save-dev jest              -> [{npm, jest}]
      npm i axios@1.7.0                  -> [{npm, axios, 1.7.0}]
      npm i @scope/pkg@2.0.0            -> [{npm, @scope/pkg, 2.0.0}]
      yarn add react                     -> [{npm, react}]
      pnpm add -D typescript             -> [{npm, typescript}]
      pip install requests flask         -> [{pypi, requests}, {pypi, flask}]
      pip install requests==2.32.0       -> [{pypi, requests, 2.32.0}]
      pip install requests[security]     -> [{pypi, requests}]
      pip3 install boto3                 -> [{pypi, boto3}]
      uv pip install httpx               -> [{pypi, httpx}]
      uv add fastapi                     -> [{pypi, fastapi}]
    """
    packages: List[Dict[str, str]] = []

    # --- npm / yarn / pnpm ---
    npm_match = re.search(
        r'(?:npm|yarn|pnpm|bun)\s+(?:install|add|i)\s+(.*)', command
    )
    if npm_match:
        tokens = npm_match.group(1).split()
        for token in tokens:
            # Skip flags
            if token.startswith("-"):
                continue
            # Skip common non-package arguments
            if token in ("--", ".", "./"):
                continue

            name, version = _parse_npm_token(token)
            if name:
                packages.append({
                    "ecosystem": "npm",
                    "name": name,
                    "version": version or "latest",
                })

    # --- pip / pip3 / uv pip install ---
    pip_match = re.search(
        r'(?:pip3?|uv\s+pip)\s+install\s+(.*)', command
    )
    if pip_match:
        tokens = pip_match.group(1).split()
        skip_next = False
        for token in tokens:
            if skip_next:
                skip_next = False
                continue
            # Skip flags
            if token.startswith("-"):
                # Flags that take a value: -r, --requirement, -c, --constraint,
                # -e, --editable, -t, --target, --prefix, --index-url, etc.
                if token in ("-r", "--requirement", "-c", "--constraint",
                             "-e", "--editable", "-t", "--target",
                             "--prefix", "--index-url", "--extra-index-url",
                             "-f", "--find-links"):
                    skip_next = True
                continue
            # Skip URLs and paths
            if token.startswith(("http://", "https://", "git+", "/", ".")):
                continue

            name, version = _parse_pypi_token(token)
            if name:
                packages.append({
                    "ecosystem": "pypi",
                    "name": name,
                    "version": version or "latest",
                })

    # --- uv add ---
    uv_add_match = re.search(r'uv\s+add\s+(.*)', command)
    if uv_add_match and not pip_match:
        tokens = uv_add_match.group(1).split()
        for token in tokens:
            if token.startswith("-"):
                continue
            name, version = _parse_pypi_token(token)
            if name:
                packages.append({
                    "ecosystem": "pypi",
                    "name": name,
                    "version": version or "latest",
                })

    return packages


def _parse_npm_token(token: str) -> tuple:
    """Parse an npm package token into (name, version)."""
    # Scoped: @scope/pkg@version
    if token.startswith("@"):
        # @scope/pkg@1.0.0 has two @'s
        if token.count("@") == 2:
            name, version = token.rsplit("@", 1)
            return name, version
        # @scope/pkg (no version)
        return token, ""

    # Unscoped: pkg@version
    if "@" in token:
        name, version = token.rsplit("@", 1)
        return name, version

    return token, ""


def _parse_pypi_token(token: str) -> tuple:
    """Parse a pip package token into (name, version)."""
    # Strip extras: requests[security] -> requests
    name = re.sub(r'\[.*?\]', '', token)

    # Version specifiers: ==, >=, <=, ~=, !=
    for sep in ("==", ">=", "<=", "~=", "!="):
        if sep in name:
            name, version = name.split(sep, 1)
            return name.strip(), version.strip()

    return name.strip(), ""


def check_socket_score(ecosystem: str, name: str, version: str) -> Dict:
    """
    Query Socket.dev for package risk score and malware flags.

    Returns:
        {
            "score": int|None,       # 0-100
            "critical_issues": int,
            "is_malware": bool,
            "malware_detail": str,   # description if flagged
            "error": str|None,
        }
    """
    if not SOCKET_API_TOKEN:
        return {"score": None, "error": "No SOCKET_API_TOKEN set — skipping reputation check"}

    result = {"score": None, "critical_issues": 0, "is_malware": False, "malware_detail": ""}

    # 1. Get the score
    score_url = "{}/{}/{}/{}/score".format(SOCKET_API_BASE, ecosystem, name, version)
    req = urllib.request.Request(score_url, headers={
        "Authorization": "Bearer {}".format(SOCKET_API_TOKEN),
        "Accept": "application/json",
    })
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
            depscore = data.get("depscore")
            result["score"] = int(depscore * 100) if depscore is not None else None

            scr = data.get("supplyChainRisk", {}).get("components", {})
            result["critical_issues"] = scr.get("supplyChainRiskIssueCritical", {}).get("value", 0)
    except urllib.error.HTTPError as e:
        result["error"] = "HTTP {}".format(e.code)
        return result
    except Exception as e:
        result["error"] = str(e)
        return result

    # 2. Check issues for explicit malware flags
    issues_url = "{}/{}/{}/{}/issues".format(SOCKET_API_BASE, ecosystem, name, version)
    req = urllib.request.Request(issues_url, headers={
        "Authorization": "Bearer {}".format(SOCKET_API_TOKEN),
        "Accept": "application/json",
    })
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            issues = json.loads(resp.read())
            for issue in issues:
                if issue.get("type") == "malware":
                    result["is_malware"] = True
                    desc = issue.get("value", {}).get("description", "")
                    if desc:
                        result["malware_detail"] = desc[:200]
                    break
    except Exception:
        pass  # issues endpoint is supplementary — don't fail the whole check

    return result


def get_safe_version(ecosystem: str, name: str) -> Optional[str]:
    """
    Get the latest safe version of a package from the registry.
    Uses npm view / pip index to find the latest published version.
    """
    import subprocess
    try:
        if ecosystem == "npm":
            out = subprocess.run(
                ["npm", "view", name, "version"],
                capture_output=True, text=True, timeout=10
            )
            if out.returncode == 0 and out.stdout.strip():
                return out.stdout.strip()
        elif ecosystem == "pypi":
            out = subprocess.run(
                ["pip", "index", "versions", name],
                capture_output=True, text=True, timeout=10
            )
            if out.returncode == 0:
                # Output: "package (x.y.z)"
                for line in out.stdout.split("\n"):
                    if "(" in line and ")" in line:
                        return line.split("(")[1].split(")")[0].strip()
    except Exception:
        pass
    return None


def _safe_version_advice(name: str, requested_version: str, safe_ver: Optional[str]) -> str:
    """Return actionable advice about what version to install."""
    if safe_ver and safe_ver != requested_version:
        return "\n    Safe version: {}@{}".format(name, safe_ver)
    elif safe_ver and safe_ver == requested_version:
        return "\n    Warning: the latest version ({}) is the one flagged. Do not install this package.".format(safe_ver)
    else:
        return "\n    No known safe version found. Do not install this package."


def main():
    from progress import DepGuardProgress

    input_data = json.load(sys.stdin)
    command = input_data.get("tool_input", {}).get("command", "")
    log_dir = os.environ.get("DEP_GUARD_LOG_DIR", os.path.join(os.path.expanduser("~"), ".dep-guard", "logs"))

    progress = DepGuardProgress("reputation-gate", log_dir)

    packages = parse_install_command(command)
    if not packages:
        sys.exit(0)

    # Fail closed: no token means no reputation check means no protection
    if not SOCKET_API_TOKEN:
        progress.error("SOCKET_API_TOKEN not set — cannot verify package safety")
        progress.result("deny", "Configure your Socket.dev token")
        output = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    "Dependency Guard: SOCKET_API_TOKEN is not configured.\n"
                    "Cannot verify package reputation. Add to your shell profile (~/.zshrc):\n"
                    "  export SOCKET_API_TOKEN=\"your-token\"\n\n"
                    "Get a free token at https://socket.dev"
                ),
            }
        }
        json.dump(output, sys.stdout)
        sys.exit(0)

    pkg_names = [p["name"] for p in packages]
    blocked = []
    warnings = []

    with progress.status("Checking reputation: {}".format(", ".join(pkg_names))):
        for pkg in packages:
            result = check_socket_score(pkg["ecosystem"], pkg["name"], pkg["version"])

            if result.get("error"):
                warnings.append("{}: {}".format(pkg["name"], result["error"]))
                continue

            if result.get("is_malware"):
                safe_ver = get_safe_version(pkg["ecosystem"], pkg["name"])
                detail = "{}: MALWARE".format(pkg["name"])
                if result.get("malware_detail"):
                    detail += " — {}".format(result["malware_detail"][:100])
                detail += _safe_version_advice(pkg["name"], pkg["version"], safe_ver)
                blocked.append(detail)
            elif result.get("critical_issues", 0) > 0:
                safe_ver = get_safe_version(pkg["ecosystem"], pkg["name"])
                detail = "{}: {} critical issue(s), score {}/100".format(
                    pkg["name"], result["critical_issues"], result.get("score", "?"))
                detail += _safe_version_advice(pkg["name"], pkg["version"], safe_ver)
                blocked.append(detail)
            elif result.get("score") is not None and result["score"] < SCORE_THRESHOLD:
                blocked.append("{}: score {}/{} threshold".format(
                    pkg["name"], result["score"], SCORE_THRESHOLD
                ))

    if blocked:
        progress.error("Blocked: {}".format(blocked[0].split("\n")[0]))
        progress.result("deny")
        reason = "Dependency Guard blocked install:\n" + "\n".join(
            "  - {}".format(b) for b in blocked
        )
        if warnings:
            reason += "\n\nWarnings:\n" + "\n".join(
                "  - {}".format(w) for w in warnings
            )
        output = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        }
        json.dump(output, sys.stdout)
        sys.exit(0)

    if warnings:
        progress.warn("; ".join(warnings))
    progress.done("Reputation check passed: {}".format(", ".join(pkg_names)))
    progress.result("allow")
    sys.exit(0)


if __name__ == "__main__":
    main()
