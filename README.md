# Dependency Guard: A Hook-Based Dependency Security Plugin for AI Coding Agents

> From raw bash hooks to Modal sandboxes — an educational walkthrough of building a dependency security plugin for AI coding agents.

**TL;DR:** AI coding agents run `npm install` and `pip install` on your machine with your credentials. This repo shows how to build a hook-based dependency security plugin from first principles: intercept installs, check reputation via Socket.dev, run them inside ephemeral Modal sandboxes, and block suspicious behavior before anything touches your host.

---

## Table of Contents

1. [What DepGuard Is](#what-depguard-is)
2. [The Threat Model](#the-threat-model)
3. [The Three Layers of Defense](#the-three-layers-of-defense)
4. [Building from Primitives](#building-from-primitives)
    - [Step 1: The Bare Hook](#step-1-the-bare-hook)
    - [Step 2: Reputation Gating](#step-2-reputation-gating)
    - [Step 3: Modal Sandbox Basics](#step-3-modal-sandbox-basics)
    - [Step 4: Sandbox Behavioral Analysis](#step-4-sandbox-behavioral-analysis)
    - [Step 5: The Composed Pipeline](#step-5-the-composed-pipeline)
    - [Step 6: Packaging for Real Agent Use](#step-6-packaging-for-real-agent-use)
5. [Cross-Agent Comparison](#cross-agent-comparison)
6. [Getting Started](#getting-started)
7. [Architecture](#architecture)
8. [Repo Structure](#repo-structure)
9. [Configuration](#configuration)
10. [Prior Art and Credits](#prior-art-and-credits)
11. [Limitations](#limitations)
12. [Contributing](#contributing)

## What DepGuard Is

DepGuard is a **hook-based dependency security plugin** for AI coding agents.

It plugs into existing agent runtimes like Claude Code and Codex, intercepts package install commands, and adds two protections before anything runs on your host:

- **Reputation gating** via Socket.dev
- **Behavioral sandbox analysis** via Modal

It is best thought of as a **plugin**, **hook pack**, or **guardrail layer**.

---

## The Threat Model

```
Developer prompt: "Add axios for HTTP requests"
         |
         v
  +---------------------+
  |  AI Coding Agent     |
  |  (Claude Code, etc.) |
  +----------+-----------+
             |
             v
  npm install axios@latest   <-- This is the kill chain entry point
             |
             v
  postinstall hook fires     <-- Arbitrary code execution, your machine, your creds
             |
             v
  RAT phones home            <-- Game over
```

There are three places you can intervene:

| Layer | What It Does | Catches | Example |
|-------|-------------|---------|---------|
| **Pre-install reputation** | Check package score before installing | Known-bad packages, typosquats | Socket.dev, Snyk, npm audit |
| **Sandbox behavioral analysis** | Run install in ephemeral container, analyze before allowing on host | Zero-day compromises, novel payloads, network exfil, background processes | This repo's core contribution |

Most existing tools cover layer 1 (reputation). **This repo builds layer 2** — the sandbox analysis that catches what reputation databases don't know about yet. The key insight: run the install in a disposable container *first*, analyze the behavioral signals, and only allow it on your host if it's clean.

---

## The Three Layers of Defense

This is the mental model for the whole repo. Each step in the [Building from Primitives](#building-from-primitives) section adds a layer:

```
+-----------------------------------------------------+
|  Layer 2: Sandbox Behavioral Analysis                |
|  Install in Modal sandbox -> analyze -> decide       |
|  Catches: unexpected file writes, network calls,    |
|           background processes, suspicious scripts   |
|  Cost: ~$0.01 per sandbox (Modal free tier works)   |
|  Latency: 10-30s                                    |
+-----------------------------------------------------+
|  Layer 1: Reputation Gating (Computational Guide)    |
|  Check Socket.dev score + malware flags              |
|  Catches: known-bad packages, typosquats             |
|  Suggests: safe version to use instead               |
|  Cost: free tier available                           |
|  Latency: 200-500ms                                 |
+-----------------------------------------------------+
|  Layer 0: The Bare Hook (Intercept Point)            |
|  Match install commands from any package manager    |
|  Catches: nothing by itself, but enables everything |
|  Cost: free                                         |
|  Latency: <10ms                                     |
+-----------------------------------------------------+
```

Each layer is independently useful. Layer 0 + Layer 1 is already a meaningful security posture. Layer 2 catches what Layer 1 misses (zero-days, packages not yet flagged by Socket.dev).

---

## Building from Primitives

Each step is a **self-contained folder** in `steps/`. Steps 01-05 each have their own `hook.sh` and Python modules so you can run them directly while learning. Step 06 is the only step that carries Claude Code and Codex hook config files for real agent integration. Files evolve across steps (same names, more functionality) and new files appear as layers are added.

All steps support **npm, yarn, pnpm, bun** (Node.js) and **pip, pip3, uv** (Python).

```
  01 bare-hook         ← Foundation: "here's how hooks work"
  02 reputation-gate   ← Primitive A: external data (Socket.dev score + malware flags + safe version)
  03 modal-sandbox     ← Primitive B: isolation (Modal containers)
  04 sandbox-analysis  ← Builds on 03: adds sb.watch() behavioral analysis inside the sandbox
  05 pipeline          ← Composes 02 + 04 into one entry point
  06 packaging         ← Wraps 05 for Claude Code and Codex real-world use
```
---

### Step 1: The Bare Hook

> `steps/01-bare-hook/` — Intercept every install command, log it, let it through.

This is the foundation. The PreToolUse hook receives the full tool call as JSON on stdin. We pattern-match on the command and log it.

```bash
# steps/01-bare-hook/hook.sh (key lines)
INPUT=$(cat)
COMMAND=$(echo "$INPUT" | jq -r '.tool_input.command // empty')

# Match npm/yarn/pnpm/bun install, pip install, uv pip install, uv add
if echo "$COMMAND" | grep -qE '(npm|yarn|pnpm|bun)\s+(install|add|i)\b|pip3?\s+install\b|uv\s+(pip\s+install|add)\b'; then
    LOG_DIR="${DEP_GUARD_LOG_DIR:-/tmp/dep-guard}"
    mkdir -p "$LOG_DIR"
    echo "[dep-guard] $(date -Iseconds) INSTALL: $COMMAND" >> "$LOG_DIR/installs.log"
    exit 0  # Allow
fi

exit 0  # Not an install command, pass through
```

**What you learn:** How Claude Code hooks receive data (JSON on stdin), how exit codes control behavior (0 = allow, 2 = deny), and the bare minimum needed to intercept package installs.

---

### Step 2: Reputation Gating

> `steps/02-reputation-gate/` — Check package reputation via Socket.dev before allowing the install. Block if below threshold.

This is a **guide** — a feedforward control that prevents bad outcomes before they happen. The hook.sh pipes JSON to `reputation_gate.py`, which parses the install command and queries Socket.dev.

```python
# steps/02-reputation-gate/reputation_gate.py (key functions)

def parse_install_command(command: str) -> List[Dict[str, str]]:
    """Extract ecosystem + package + version from install commands.
    Handles: npm/yarn/pnpm/bun install, pip/pip3/uv install,
    scoped packages (@scope/name), versioned (pkg@1.0.0, pkg==1.0.0),
    multiple packages, and flags like --save-dev."""
    ...

def check_socket_score(ecosystem: str, name: str, version: str) -> Dict:
    """Query Socket.dev for package risk score.
    Returns {"score": int|None, "critical_alerts": [...], "error": str|None}"""
    ...

# Decision: critical alerts or score < threshold -> DENY
if blocked:
    output = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }
    json.dump(output, sys.stdout)
```

**What you learn:** How to deny tool calls with structured JSON output, how to integrate external APIs into a hook, and the guide pattern. Note: this catches *known-bad* packages. It cannot catch zero-days.

---

### Step 3: Modal Sandbox Basics

> `steps/03-modal-sandbox/` — **NEW.** Run the install in an ephemeral Modal sandbox. Report pass/fail. No analysis yet.

This step introduces the isolation primitive. Instead of installing directly on your machine, the install runs inside a Modal sandbox (gVisor container) first. If the install fails or crashes in the sandbox, it's blocked. If it succeeds, the host install proceeds.

```python
# steps/03-modal-sandbox/sandbox.py (key function)

def run_in_sandbox(command: str, cwd: str, ecosystem: str) -> Dict[str, Any]:
    """Spawn a Modal sandbox, run the install, report pass/fail."""
    app = modal.App.lookup("depguard", create_if_missing=True)
    image = build_image(ecosystem)

    sb = modal.Sandbox.create(
        app=app, image=image, timeout=SANDBOX_TIMEOUT,
        block_network=False, workdir="/workspace",
    )
    try:
        # Copy project lockfiles into sandbox
        for f in lockfiles.get(ecosystem, []):
            local = os.path.join(cwd, f)
            if os.path.exists(local):
                sb.filesystem.copy_from_local(local, "/workspace/{}".format(f))

        # Run the install
        proc = sb.exec("bash", "-c",
            "cd /workspace && {} 2>&1 | tail -200".format(command),
            timeout=INSTALL_TIMEOUT)
        stdout = proc.stdout.read()
        proc.wait()
        exit_code = proc.returncode

        if exit_code != 0:
            return {"decision": "deny", "reason": "Install failed in sandbox ..."}
        return {"decision": "allow", "reason": "Install succeeded in sandbox."}
    finally:
        sb.terminate()
```

The hook.sh also includes Layer 1 (reputation gating) before spawning the sandbox. If Modal is not configured, the hook sends a `systemMessage` warning — never a silent allow.

**What you learn:** How to create Modal sandboxes, copy project files into them, exec commands, and make decisions based on results. This is the building block for Step 4's full behavioral analysis.

---

### Step 4: Sandbox Behavioral Analysis

> `steps/04-sandbox-analysis/` — Full behavioral analysis inside the sandbox: filesystem diff, network monitoring, process checking, decision engine.

This is the **core contribution** of the repo. The sandbox runs the install, then a battery of checks analyze what happened inside:

```python
# steps/04-sandbox-analysis/snapshot_diff.py (analysis engine)

WATCHED_DIRS = ["/tmp", "/var/tmp", "/root", "/etc", "/opt", "/dev/shm"]

def analyze_sandbox(sb, pre_files, pre_procs, ecosystem) -> list[dict]:
    """Run all post-install checks inside the sandbox."""
    signals = []

    # 1. Filesystem diff: new files in system dirs
    post_files = _take_manifest(sb)
    new_files = sorted(post_files - pre_files)
    if new_files:
        signals.append({"type": "filesystem_write_outside_workspace", "severity": "high", ...})

    # 2. New executable files in system dirs
    # 3. Background processes that outlive the install
    # 4. Network connections (ss) to non-registry hosts
    # 5. Postinstall script content analysis (obfuscation indicators)
    return signals

def make_decision(signals: list[dict]) -> dict:
    """Any critical -> DENY. 2+ high -> DENY. 1 high -> WARN. None -> ALLOW."""
    ...
```

The decision engine is a heuristic: any critical-severity signal (unexpected network connection, background process) triggers an immediate deny. Two or more high-severity signals (filesystem writes outside workspace, new executables) also deny. A single high signal warns. The output includes a `diff_report` compatible with Step 5's LLM classifier.

**What you learn:** The analyze-before-execute pattern (instead of the old detect-after-damage approach), how to build a multi-signal decision engine, and what behavioral indicators distinguish legitimate installs from compromised ones.

---

### Step 5: The Composed Pipeline

> `steps/05-pipeline/` — Single entry point that composes reputation + sandbox with fail-safe parsing and structured audit logging.

```python
# steps/05-pipeline/pipeline.py (architecture)

from reputation_gate import parse_install_command, check_socket_score, get_safe_version
from snapshot_diff import run_in_sandbox

def main():
    # 1. Parse the install command
    packages = parse_install_command(command)

    # Fail-safe: if we detect an install but can't parse packages,
    # sandbox it anyway instead of silently disengaging
    if not packages:
        progress.warn("Could not parse packages — running sandbox anyway")

    # 2. Layer 1: Reputation gating (fast, cheap)
    #    - Checks Socket.dev score + /issues endpoint for malware flags
    #    - If blocked, suggests safe version via npm view
    for pkg in packages:
        result = check_socket_score(pkg["ecosystem"], pkg["name"], pkg["version"])
        if result.get("is_malware"):
            safe_ver = get_safe_version(pkg["ecosystem"], pkg["name"])
            # DENY with: "axios@1.14.1 is malware. Use axios@1.14.0 instead."

    # 3. Layer 2: Modal sandbox analysis (the main event)
    sandbox_result = run_in_sandbox(command, cwd, ecosystem)

    # 4. Output decision: ALLOW / WARN / DENY
    # 5. Write forensic audit log
```

**What you learn:** How to compose multiple guardrail layers into a single pipeline, fail-safe design (never silently disengage), and how reputation + sandbox cover different time windows (known threats vs zero-days).

---

### Step 6: Packaging for Real Agent Use

> `steps/06-packaging-for-real-agent-use/` — Wrap the Step 5 pipeline so it is ready to use in Claude Code and Codex.

Step 5 is the final detection and decision engine. Step 6 is the distribution layer: it points agent hook configs at the packaged launcher in `plugin/bin/dep-guard`, keeps the top-level `plugin/` directory as the real integration surface, and gives the repo a clean final step for people who want to actually install it.

```text
steps/06-packaging-for-real-agent-use/
├── hook.sh            -> delegates to plugin/bin/dep-guard
├── claude-hooks.json  -> Claude Code repo-local hook config
├── codex-hooks.json   -> Codex repo-local hook config
└── README.md          -> packaging/install notes
```

**What you learn:** How to turn a working security pipeline into something a real Claude Code or Codex user can install and run.

### How the Pipeline Runs End-to-End

When the agent tries `npm install axios@1.14.1`:

```
hook.sh receives JSON on stdin
  │
  ├── Resolves .venv/bin/python3, sets PYTHONPATH, loads .env
  └── Pipes JSON to pipeline.py
        │
        ├── parse_install_command("npm install axios@1.14.1")
        │   → [{ecosystem: "npm", name: "axios", version: "1.14.1"}]
        │
        ├── LAYER 1: check_socket_score("npm", "axios", "1.14.1")
        │   ├── GET /v0/npm/axios/1.14.1/score → depscore: 0.39 (39/100)
        │   ├── GET /v0/npm/axios/1.14.1/issues → type: "malware" ✗
        │   ├── get_safe_version("npm", "axios")
        │   │   └── npm view axios version → "1.14.0"
        │   └── DENY: "axios: MALWARE. Safe version: axios@1.14.0"
        │
        └── LAYER 2: SKIPPED (Layer 1 already denied)
```

When the agent tries `npm install axios@1.7.9` (safe version):

```
        ├── LAYER 1: check_socket_score("npm", "axios", "1.7.9")
        │   ├── score: 70/100 ✓
        │   ├── issues: no malware ✓
        │   └── PASS
        │
        ├── LAYER 2: run_in_sandbox("npm install axios@1.7.9")
        │   ├── modal.Sandbox.create() → gVisor container
        │   ├── Copy package.json, lockfiles into sandbox
        │   ├── Start sb.watch() on /tmp, /root, /etc, /opt, /var/tmp, /dev/shm
        │   ├── Run install (60s timeout)
        │   │   └── npm install finishes in 3s, exit code 0
        │   ├── Check for orphaned processes → none
        │   ├── Stop watchers → 96 events → filter benign → 0 suspicious
        │   ├── Check network (ss -tnp) → only registry traffic
        │   ├── Check postinstall scripts → none found
        │   ├── make_decision([]) → ALLOW
        │   └── sb.terminate()
        │
        └── ALLOW → agent proceeds to install on host
```

When sandbox catches something (e.g., a zero-day not yet flagged by Socket.dev):

```
        ├── LAYER 1: PASS (not yet in Socket.dev's database)
        │
        ├── LAYER 2: run_in_sandbox("npm install evil-pkg@1.0.0")
        │   ├── sb.watch() captures:
        │   │   ├── Create: /tmp/.evil-staging/payload.bin (SUSPICIOUS)
        │   │   ├── Create→Delete: /workspace/.../postinstall.js (ANTI-FORENSICS)
        │   │   └── Create: /root/.evil-creds (SUSPICIOUS)
        │   ├── Orphaned processes: sleep 300 (CRITICAL)
        │   ├── Network: SYN-SENT to 192.0.2.1:8000 (CRITICAL)
        │   ├── Postinstall: contains eval(, child_process (SUSPICIOUS)
        │   ├── make_decision([2 critical, 2 high]) → DENY
        │   ├── get_safe_version("npm", "evil-pkg") → "0.9.0"
        │   └── DENY: "4 signals. Safe version: evil-pkg@0.9.0"
        │
        └── DENY → agent blocked, user informed
```

Every deny — whether from reputation or sandbox — tells the user what to install instead.

---

## Cross-Agent Comparison

The dependency guard pattern isn't specific to Claude Code. The *principle* — intercept installs, check reputation, sandbox, classify — applies to any AI coding agent. The *implementation* is more portable than you'd expect.

| Agent | Hook Extension Point | Hook Wire Format | Sandbox Model | Blast Radius |
|-------|----------------------|------------------|---------------|-------------|
| **Claude Code** | `PreToolUse` hooks in `settings.json` | JSON on stdin, exit 2 to deny | None by default — runs on host | Full host access |
| **OpenAI Codex CLI** | `PreToolUse` in `hooks.json` | Same JSON format (shared lineage) | Cloud: sandboxed. Local CLI: host | Varies by mode |
| **Devin (Cognition)** | First-class Devbox VM with state machine fixtures | N/A — sandbox is the defense | Full VM isolation | Minimal |
| **Cursor** | `beforeShellExecution` hooks (since v1.7) | Different format | None — runs on host | Full host access |

**Codex CLI's hook engine was modeled directly on Claude Code's** — the internal source even calls it `ClaudeHooksEngine`. The JSON wire format (`tool_input.command`, `hook_event_name`, `session_id`, `hookSpecificOutput` with `permissionDecision`) is nearly identical. This means **DepGuard's hook scripts work with both agents out of the box** — only the configuration file differs (`settings.json` for Claude Code, `hooks.json` for Codex). In this repo, Step 06 is the integration step that ships those config files.

Note that Codex has two modes: **Codex Cloud** (sandboxed container, contained blast radius) and **Codex CLI** (runs locally on your machine, same host access as Claude Code). The local CLI is where DepGuard adds value — cloud Codex has containment built in.

**Devin** solves this at the infrastructure layer. Its Devbox VM is an isolated environment where a compromised package can't reach host credentials. The blast radius is contained by design.

The core tension is **sandbox vs. local agent runtime**. Sandboxes are safer by default but less flexible. Local agent runtimes are more powerful but expose your machine. In practice, you want both: a sandbox for containment and a hook-based guardrail for detection and policy. That's exactly what DepGuard does — it adds Modal sandboxes and reputation checks to existing agent hooks.

---

## Getting Started

### Prerequisites

- Python 3.9+
- `jq` (for JSON parsing in hook scripts) — `brew install jq` / `apt install jq`
- [uv](https://docs.astral.sh/uv/) (recommended) or pip

### Install

```bash
git clone https://github.com/yongquantan/dependency-guard.git
cd dependency-guard
uv sync
```

### Modal setup (required for Steps 03-05)

Steps 03-05 run installs inside a [Modal](https://modal.com) sandbox — an ephemeral gVisor container that lets you analyze the install *before* anything touches your host. You'll need a Modal account (free tier works).

```bash
# Authenticate (opens browser)
modal setup

# Verify it works
modal run --command "echo hello from modal"
```

### Run tests

```bash
# Install dev deps (pytest, ruff) if you haven't
uv sync --extra dev

uv run pytest -v
```

### Try a step

Each step is self-contained. Pipe simulated hook JSON to test:

```bash
# Step 01: bare hook — logs and allows
echo '{"tool_input":{"command":"npm install axios"}}' | bash steps/01-bare-hook/hook.sh
cat /tmp/dep-guard/installs.log

# Step 02: reputation gate — checks Socket.dev (needs SOCKET_API_TOKEN)
export SOCKET_API_TOKEN="your-token"
echo '{"tool_input":{"command":"npm install axios"}}' | bash steps/02-reputation-gate/hook.sh

# Step 04: full sandbox analysis — installs in container, analyzes, returns verdict
echo '{"tool_input":{"command":"npm install axios"},"session_id":"test1","cwd":"'$(pwd)'"}' \
  | bash steps/04-sandbox-analysis/hook.sh

# Step 06: packaged real-use wrapper — runs through plugin/bin/dep-guard
echo '{"tool_input":{"command":"npm install axios"},"session_id":"test6","cwd":"'$(pwd)'"}' \
  | bash steps/06-packaging-for-real-agent-use/hook.sh
```

### Wire into your agent

If you want the final engine directly, use Step 5.
If you want the install surface a real user would actually adopt, use Step 6.

Copy the hook config for your agent into the right location:

**Claude Code** — copy to `.claude/settings.json`:
```bash
cp steps/06-packaging-for-real-agent-use/claude-hooks.json .claude/settings.json
```

**Codex CLI** — copy to `.codex/hooks.json` and enable hooks:
```bash
mkdir -p .codex
cp steps/06-packaging-for-real-agent-use/codex-hooks.json .codex/hooks.json
# Also add to ~/.codex/config.toml:
# [features]
# codex_hooks = true
```

---

## Architecture

The entire defense runs as a single **PreToolUse** hook. No PostToolUse needed — the sandbox runs the install before the host, not after.

```
Agent: "npm install axios"
  |
  v
PreToolUse Hook
  |
  +-> Parse command (npm/yarn/pnpm/bun/pip/uv)
  |
  +-> Layer 1: Reputation check (Socket.dev)
  |     +-- malware flag or critical alerts --> DENY + suggest safe version
  |     +-- score < 60 --> DENY
  |     +-- score >= 60 --> continue
  |
  +-> Layer 2: Spawn Modal sandbox
  |     +-- Copy lockfiles into container
  |     +-- Run install inside sandbox
  |     +-- Start sb.watch() file watchers on /tmp, /root, /etc
  |     +-- Analyze after install:
  |     |     - File watch events (real-time, catches transient files)
  |     |     - Network connections (ss -tnp)
  |     |     - Background processes (orphan detection + kill)
  |     |     - Postinstall script content (obfuscation check)
  |     +-- Decision engine:
  |           - Any critical signal --> DENY
  |           - 2+ high signals --> DENY
  |           - 1 high signal --> WARN
  |           - Clean --> continue
  |
  +-> Decision: ALLOW / WARN / DENY
  |
  v
If allowed: install runs on host
If denied: agent is told why, install blocked
If warned: agent sees systemMessage, can ask user
```

---

## Repo Structure

```
dependency-guard/
├── README.md
├── pyproject.toml                      # Python 3.9+, deps: modal
├── .env.example                        # Configuration template
├── LICENSE                             # MIT
│
├── steps/                              # Educational: build from primitives
│   ├── 01-bare-hook/                   # Layer 0: intercept and log
│   │   └── hook.sh
│   │
│   ├── 02-reputation-gate/             # + Layer 1: Socket.dev score + malware + safe version
│   │   ├── hook.sh
│   │   └── reputation_gate.py
│   │
│   ├── 03-modal-sandbox/               # + Layer 2a: sandbox pass/fail (no analysis)
│   │   ├── hook.sh
│   │   └── sandbox.py
│   │
│   ├── 04-sandbox-analysis/            # + Layer 2b: sb.watch() behavioral analysis
│   │   ├── hook.sh
│   │   └── snapshot_diff.py
│   │
│   ├── 05-pipeline/                    # Final composed security engine
│       ├── hook.sh
│       ├── pipeline.py
│       ├── reputation_gate.py
│       └── snapshot_diff.py
│   │
│   └── 06-packaging-for-real-agent-use/ # Packaging wrapper for Claude Code and Codex
│       ├── hook.sh
│       ├── claude-hooks.json
│       ├── codex-hooks.json
│       └── README.md
│
├── plugin/                             # Real packaging surface used by Step 6
│   ├── .claude-plugin/
│   │   └── plugin.json
│   ├── hooks/
│   │   └── hooks.json
│   ├── skills/
│   │   └── supply-chain-review/
│   ├── commands/
│   │   └── dep-audit.md
│   ├── bin/
│   │   └── dep-guard
│   └── settings.json
│
└── tests/
    ├── test_pipeline.py                # Command parsing, decision engine, fixtures
    ├── test_sandbox.py                 # Sandbox decision engine (no Modal needed)
    └── fixtures/
        ├── benign-diff.json            # Clean install diff
        ├── malicious-diff.json         # Simulated RAT install diff
        ├── suspicious-diff.json        # Borderline case
        ├── test-packages.json          # Safe + known-malicious package lists
        └── axios-attack-signals.json   # Simulated axios attack signals
```

---

## Configuration

All configuration is via environment variables. Copy `.env.example` to `.env` and fill in the values you need.

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `SOCKET_API_TOKEN` | No | (empty) | Socket.dev API token for reputation checks (free tier). Without it, Layer 1 is skipped with a warning. |
| `DEP_GUARD_SCORE_THRESHOLD` | No | `60` | Minimum Socket.dev score to allow a package. |
| `DEP_GUARD_LOG_DIR` | No | `~/.dep-guard/logs` | Directory for audit logs and sandbox results. |

**Python dependencies:** The code uses only stdlib except for `modal` (Steps 03-05). No LLM API keys required. No heavy frameworks.

---

## Using as a Claude Code Plugin

Everything in the `steps/` directory is educational. Step 6 is the final packaging step, and the top-level `plugin/` directory is the actual Claude Code packaging surface it wraps.

### Quick Install

```bash
# Load directly during development:
claude --plugin-dir ./plugin

# Or copy the Step 6 hook config into your project:
cp steps/06-packaging-for-real-agent-use/claude-hooks.json .claude/settings.json
```

### Plugin Structure

The plugin launcher ultimately routes into the Step 5 pipeline. See `plugin/hooks/hooks.json` for the hook configuration, `plugin/bin/dep-guard` for the packaged launcher, and `plugin/.claude-plugin/plugin.json` for the manifest.

The `supply-chain-review` skill is model-invoked — Claude automatically uses it when you ask about dependency security. The `/dep-audit` command triggers an on-demand security review.

---

## Prior Art and Credits

This repo stands on the shoulders of people who caught real attacks and shared their methods:

- **Joe Desimone (Elastic Security Labs)** — Built the [supply-chain-monitor](https://github.com/elastic/supply-chain-monitor) that caught the axios compromise. The "diff releases + LLM classification" pattern is his. His [write-up](https://www.elastic.co/security-labs/how-we-caught-the-axios-supply-chain-attack) is essential reading.
- **Callum McMahon (FutureSearch)** — Discovered the litellm compromise while testing a Cursor MCP plugin.
- **SentinelOne** — Their behavioral AI caught the litellm RAT when Claude Code installed it on a developer's machine, demonstrating exactly why host-level agents need supply chain defenses.
- **attach-guard** — A Claude Code plugin by Hammad Tariq that gates installs on Socket.dev scores. Covers Layer 1 well. This repo adds Layer 2 (sandbox). The two are complementary.
- **Latio (secure-supply-chain-skills)** — A Claude Code skill for auditing and hardening supply chain configurations. Different focus (repo-level hardening vs. real-time install interception).

### The Devin Angle

Cognition's Devin takes a fundamentally different approach: rather than detecting compromises, it prevents blast radius by running in an isolated Devbox VM. There's no hook needed because the sandbox *is* the defense.

This doesn't make one approach better. They're complementary:
- Devin's sandbox prevents damage even from zero-day attacks
- This repo's hooks detect attacks (useful for incident response and forensics)
- DepGuard bridges the gap: it adds sandboxes and policy checks to local agent workflows for both containment and detection

---

## Limitations

Dependency Guard's sandbox catches **behavioral compromise indicators** — unexpected file writes, network connections, background processes, and suspicious install scripts. The Modal sandbox significantly reduces the attack surface compared to host-only analysis, but it does **not** catch:

- **In-memory-only attacks** — a malicious postinstall script that reads credentials from the sandbox environment, exfiltrates them over HTTPS to a host on the registry allowlist, and exits without writing to disk or leaving a process running. The sandbox has no visibility into memory contents.
- **Delayed activation** — attacks that install benign-looking code which activates later (e.g., via a cron job or `.pth` file that only triggers on import). The sandbox only observes behavior during the install itself.
- **Sandbox evasion** — malware that detects it's running in a container (checking for `/proc/1/cgroup`, limited resources, etc.) and behaves benignly, only activating on real hosts.
- **Registry allowlist bypass** — network exfiltration to domains that look like legitimate registries or use DNS tunneling. The current network check is allowlist-based and can be fooled.

**Recommendation:** Pair DepGuard with an EDR (SentinelOne, CrowdStrike, Elastic Defend) for host-level behavioral detection. DepGuard is a defense-in-depth layer, not a standalone solution. The ideal posture is: **sandbox for pre-install analysis + hooks for detection + EDR for runtime response**.

---

## Contributing

This is an educational repo first and a tool second. Contributions that improve the teaching are as valuable as contributions that improve the code.

Ideas for contribution:
- **Port to other agents** — Cursor `beforeShellExecution` hook implementation
- **Better package parsing** — The regex-based parser handles common cases but could be more robust for edge cases
- **Network analysis** — DNS monitoring inside the sandbox for more granular exfiltration detection
- **Evaluation suite** — Test against known-malicious package diffs to measure detection rate and false positive rate
- **Persistent forensics** — Store sandbox results in Modal volumes for cross-session analysis

---

## License

MIT. Use it, fork it, build on it.
