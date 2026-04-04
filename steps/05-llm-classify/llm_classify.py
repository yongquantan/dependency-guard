#!/usr/bin/env python3
"""
Step 4: LLM-as-Judge Classification.

Feeds sandbox diff reports (including file contents and signal details)
to Claude for classification. This is the inferential sensor — expensive
but catches patterns that heuristics miss.

Now works with the Modal sandbox flow: receives a diff_report on stdin
(from the sandbox result) rather than reading files from disk.

Requires: ANTHROPIC_API_KEY environment variable.
Set DEP_GUARD_SKIP_LLM=1 to disable.

Usage:
  # Pipe a diff_report JSON:
  echo '{"suspicious_sensitive_changes":[...]}' | python3 llm_classify.py --package axios --ecosystem npm

  # Or pipe the full sandbox result (extracts diff_report automatically):
  echo '{"decision":"warn","diff_report":{...}}' | python3 llm_classify.py --package axios --ecosystem npm
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, Optional

ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY", "")
MODEL = os.environ.get("DEP_GUARD_MODEL", "claude-sonnet-4-20250514")

CLASSIFICATION_PROMPT = """You are a supply chain security analyst. You are reviewing signals \
detected during a package installation that was run inside a sandboxed container.

A legitimate package install should:
- Only add/modify files within the package's own directory
- Not write files to system directories (/tmp, /etc, /root, /dev/shm)
- Not create new executables outside the package directory
- Not spawn background processes that outlive the install
- Not make network connections to hosts other than package registries
- Not contain obfuscated code, encoded payloads, or suspicious URLs in install scripts

Analyze the following signals from the sandbox analysis.

PACKAGE: {package_name}
ECOSYSTEM: {ecosystem}

SIGNALS DETECTED:
{signals}

SUSPICIOUS FILE/PATH CHANGES ({sensitive_count}):
{sensitive_changes}

INSTALL SCRIPT CONTENT (if found):
{script_contents}

Respond with ONLY a JSON object (no markdown, no backticks, no explanation):
{{"verdict": "benign" | "suspicious" | "malicious", \
"confidence": 0.0, \
"reasoning": "one sentence explanation", \
"indicators": ["list", "of", "specific", "concerns"]}}"""


def classify_diff(diff_report: Dict[str, Any], package_name: str, ecosystem: str,
                  signals: Optional[list] = None) -> Dict:
    """Send diff report + signals to Claude for classification."""
    if not ANTHROPIC_API_KEY:
        return {"verdict": "unknown", "error": "No ANTHROPIC_API_KEY set"}

    if os.environ.get("DEP_GUARD_SKIP_LLM", "") == "1":
        return {"verdict": "skipped", "error": "LLM classification disabled"}

    # Format signals for the prompt
    signal_text = "(none)"
    if signals:
        signal_text = "\n".join(
            "  [{}] {}: {}".format(s.get("severity", "?"), s.get("type", "?"), s.get("detail", ""))
            for s in signals
        )

    # Extract script content previews from signals
    script_contents = []
    for s in (signals or []):
        if s.get("content_preview"):
            script_contents.append("--- {} ---\n{}".format(
                s.get("detail", "unknown script")[:100],
                s["content_preview"][:500]
            ))

    prompt = CLASSIFICATION_PROMPT.format(
        package_name=package_name,
        ecosystem=ecosystem,
        signals=signal_text,
        sensitive_count=len(diff_report.get("suspicious_sensitive_changes", [])),
        sensitive_changes="\n".join(
            "  [{}] {}: {}".format(c.get("severity", "?"), c.get("type", "?"), c.get("path", "?"))
            for c in diff_report.get("suspicious_sensitive_changes", [])
        ) or "  (none)",
        script_contents="\n\n".join(script_contents) if script_contents else "(none found)",
    )

    # Progress is optional — caller may or may not pass it
    try:
        from progress import DepGuardProgress
        _progress = DepGuardProgress("llm-classify")
    except ImportError:
        _progress = None

    if _progress:
        ctx = _progress.status("Classifying {} signal(s) via {}...".format(len(signals or []), MODEL))
    else:
        ctx = None

    payload = json.dumps({
        "model": MODEL,
        "max_tokens": 500,
        "messages": [{"role": "user", "content": prompt}],
    }).encode()

    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "x-api-key": ANTHROPIC_API_KEY,
            "anthropic-version": "2023-06-01",
        },
    )

    try:
        if ctx:
            ctx.__enter__()
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read())
            text = data["content"][0]["text"]
            start = text.find("{")
            end = text.rfind("}")
            if start != -1 and end != -1 and end > start:
                result = json.loads(text[start:end + 1])
                if ctx:
                    ctx.__exit__(None, None, None)
                if _progress:
                    _progress.done("LLM verdict: {} (confidence: {})".format(
                        result.get("verdict", "?"), result.get("confidence", "?")))
                return result
            if ctx:
                ctx.__exit__(None, None, None)
            return {"verdict": "unknown", "error": "Could not parse LLM response", "raw": text[:200]}
    except Exception as e:
        if ctx:
            ctx.__exit__(None, None, None)
        if _progress:
            _progress.error("LLM classification failed: {}".format(e))
        return {"verdict": "unknown", "error": str(e)}


def main():
    """
    Reads a diff_report (or full sandbox result) from stdin.
    Requires --package and --ecosystem args.
    Outputs classification JSON to stdout.
    """
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--package", required=True)
    parser.add_argument("--ecosystem", default="npm", choices=["npm", "pypi"])
    args = parser.parse_args()

    input_data = json.load(sys.stdin)

    # Accept either a raw diff_report or a full sandbox result
    if "diff_report" in input_data:
        diff_report = input_data["diff_report"]
        signals = input_data.get("signals", [])
    else:
        diff_report = input_data
        signals = []

    if not diff_report.get("suspicious_sensitive_changes") and not signals:
        # Nothing suspicious to classify
        json.dump({"verdict": "benign", "confidence": 1.0, "reasoning": "No signals to classify"}, sys.stdout)
        sys.exit(0)

    verdict = classify_diff(diff_report, args.package, args.ecosystem, signals=signals)
    json.dump(verdict, sys.stdout)


if __name__ == "__main__":
    main()
