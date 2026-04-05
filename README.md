# Dependency Guard: A Dependency Security Runtime for AI Coding Agents

> From raw bash hooks to Modal sandboxes — an educational walkthrough of building a dependency security plugin for AI coding agents. Today the production install surface is the Claude Code plugin; Codex CLI hook support is still in progress.

<p align="center">
  <img src="assets/architecture.svg" alt="DepGuard Architecture" width="700"/>
</p>

**TL;DR:** AI coding agents run `npm install` and `pip install` on your machine with your credentials. This repo shows how to build a hook-based dependency security plugin from first principles: intercept installs, check reputation via Socket.dev, run them inside ephemeral Modal sandboxes, and block suspicious behavior before anything touches your host.

### What it looks like

**Malicious package blocked — safe version suggested:**

<p align="center">
  <img src="assets/terminal-deny.svg" alt="DepGuard blocking axios@1.14.1" width="650"/>
</p>

**Clean package analyzed and allowed:**

<p align="center">
  <img src="assets/terminal-allow.svg" alt="DepGuard allowing express" width="650"/>
</p>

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

It plugs into existing agent runtimes like Claude Code, intercepts package install commands, and adds two protections before anything runs on your host. Codex CLI support is under active development:

- **Reputation gating** via Socket.dev
- **Behavioral sandbox analysis** via Modal

It is best thought of as a **plugin**, **hook pack**, or **guardrail layer**.

---

## The Threat Model

The axios attack (March 31, 2026) — a DPRK-linked group hijacked a maintainer account and published trojanized versions. The postinstall hook dropped a cross-platform RAT in under 2 seconds:

```mermaid
flowchart LR
    A["Developer: 'Add axios for HTTP requests'"] --> B["AI Agent runs: npm install axios@1.14.1"]
    B --> C["postinstall hook fires (T+0s)"]
    C --> D["Downloads plain-crypto-js phantom dependency"]
    D --> E["Drops RAT binary to /tmp/ and /Library/Caches/"]
    E --> F["C2 callback to sfrclak.com:8000 (T+1.1s)"]
    F --> G["Credential harvest: ~/.ssh, ~/.aws, env vars"]
    G --> H["Self-deletes postinstall script (anti-forensics)"]

    style A fill:#1f6feb,color:white
    style B fill:#d29922,color:white
    style C fill:#da3633,color:white
    style D fill:#da3633,color:white
    style E fill:#da3633,color:white
    style F fill:#da3633,color:white
    style G fill:#da3633,color:white
    style H fill:#da3633,color:white
```

> *Sources: [Elastic Security Labs](https://www.elastic.co/security-labs/axios-one-rat-to-rule-them-all) · [Socket.dev](https://socket.dev/blog/axios-npm-package-compromised) · [Snyk](https://snyk.io/blog/axios-npm-package-compromised-supply-chain-attack-delivers-cross-platform/) · [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/04/01/mitigating-the-axios-npm-supply-chain-compromise/)*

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

Each step is a **self-contained folder** in `steps/`. Steps 01-05 each have their own `hook.sh` and Python modules so you can run them directly while learning. The downloadable Claude Code plugin lives in `plugin/`. Files evolve across steps (same names, more functionality) and new files appear as layers are added.

All steps support **npm, yarn, pnpm, bun** (Node.js) and **pip, pip3, uv** (Python).

```
  01 bare-hook         ← Foundation: "here's how hooks work"
  02 reputation-gate   ← Primitive A: external data (Socket.dev score + malware flags + safe version)
  03 modal-sandbox     ← Primitive B: isolation (Modal containers)
  04 sandbox-analysis  ← Builds on 03: adds sb.watch() behavioral analysis inside the sandbox
  05 pipeline          ← Composes 02 + 04 into one entry point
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

This step is sandbox-only. It does **not** include reputation gating yet. If Modal is not configured, the hook sends a `systemMessage` warning rather than silently pretending the install was verified.

**What you learn:** How to create Modal sandboxes, copy project files into them, exec commands, and make decisions based on results. This is the building block for Step 4's full behavioral analysis.

---

### Step 4: Sandbox Behavioral Analysis

> `steps/04-sandbox-analysis/` — Full behavioral analysis inside the sandbox: filesystem diff, network monitoring, process checking, decision engine.

This is the **core contribution** of the repo. The sandbox runs the install, then a battery of checks analyze what happened inside:

```python
# steps/04-sandbox-analysis/ (split by concern)

WATCHED_DIRS = ["/tmp", "/var/tmp", "/root", "/etc", "/opt", "/dev/shm"]

def run_install_in_sandbox(command, cwd, ecosystem) -> SandboxArtifacts:
    """Spawn Modal sandbox, run install, return raw artifacts."""
    ...

def collect_signals(artifacts, ecosystem, exec_fn) -> list[dict]:
    """Turn raw artifacts into normalized security signals."""
    signals = analyze_watch_events(artifacts.watch_events)
    signals.extend(collect_process_signals(...))
    signals.extend(collect_network_signals(exec_fn))
    signals.extend(collect_script_signals(ecosystem, exec_fn))
    signals.extend(collect_timeout_signals(...))
    return signals

def make_decision(signals) -> dict:
    """Any critical -> DENY. 2+ high -> DENY. 1 high -> WARN. None -> ALLOW."""
    ...
```

The decision engine is a heuristic: any critical-severity signal (unexpected network connection, background process) triggers an immediate deny. Two or more high-severity signals (filesystem writes outside workspace, new executables) also deny. A single high signal warns.

**What you learn:** The analyze-before-execute pattern (instead of the old detect-after-damage approach), how to build a multi-signal decision engine, and what behavioral indicators distinguish legitimate installs from compromised ones.

---

### Step 5: The Composed Pipeline

> `steps/05-pipeline/` — Single entry point that composes reputation + sandbox with fail-safe parsing and structured audit logging.

```python
# steps/05-pipeline/pipeline.py (architecture)

from reputation_gate import parse_install_command, check_socket_score, get_safe_version
from sandbox_runtime import run_in_sandbox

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

### How the Pipeline Runs End-to-End

When the agent tries `npm install axios@1.14.1`:

```
hook.sh receives JSON on stdin
  │
  ├── Resolves the runtime Python and environment
  │   ├── Step folders use the repo `.venv` and may auto-load `.env`
  │   └── The packaged plugin/runtime uses plugin config and `~/.dep-guard/.venv`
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
| **OpenAI Codex CLI** | `PreToolUse` in `hooks.json` | Similar JSON format | Cloud: sandboxed. Local CLI: host | Varies by mode |
| **Devin (Cognition)** | First-class Devbox VM with state machine fixtures | N/A — sandbox is the defense | Full VM isolation | Minimal |
| **Cursor** | `beforeShellExecution` hooks (since v1.7) | Different format | None — runs on host | Full host access |

**Codex CLI's hook engine appears to share lineage with Claude Code's**, and the JSON wire format is very close (`tool_input.command`, `hook_event_name`, `session_id`, `hookSpecificOutput` with `permissionDecision`). In practice, though, local Codex hook behavior is still inconsistent enough that this repo does **not** currently treat Codex support as production-ready. In this repo, the packaged install surface is the Claude Code plugin, while the step folders remain the directly runnable reference implementation.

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

# Step 03: sandbox pass/fail — runs install in Modal with no deep analysis
echo '{"tool_input":{"command":"npm install axios"},"session_id":"test3","cwd":"'$(pwd)'"}' | bash steps/03-modal-sandbox/hook.sh

# Step 04: full sandbox analysis — installs in container, analyzes, returns verdict
echo '{"tool_input":{"command":"npm install axios"},"session_id":"test1","cwd":"'$(pwd)'"}' | bash steps/04-sandbox-analysis/hook.sh

# Step 05: composed pipeline — reputation + sandbox together
echo '{"tool_input":{"command":"npm install axios"},"session_id":"test5","cwd":"'$(pwd)'"}' | bash steps/05-pipeline/hook.sh
```

The educational steps stay directly runnable. The packaged install surface is the Claude Code plugin in `plugin/`.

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
├── bin/
│   └── dep-guard                        # Shared launcher used by local hook experiments
├── codex-hooks.json.example             # Experimental Codex hook example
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
│   │   ├── sandbox_runtime.py
│   │   ├── signal_collection.py
│   │   ├── decision_engine.py
│   │   └── models.py
│   │
│   └── 05-pipeline/                    # Final composed security engine
│       ├── hook.sh
│       ├── pipeline.py
│       ├── reputation_gate.py
│       ├── sandbox_runtime.py
│       ├── signal_collection.py
│       ├── decision_engine.py
│       └── models.py
│
├── plugin/                             # Self-contained Claude Code plugin
│   ├── .claude-plugin/
│   │   └── plugin.json
│   ├── hooks/
│   │   └── hooks.json
│   ├── runtime/                        # Bundled runtime used by the plugin
│   ├── skills/
│   │   └── supply-chain-review/
│   ├── commands/
│   │   └── dep-audit.md
│   ├── bin/
│   │   ├── dep-guard
│   │   └── setup.sh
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

For local/Codex setup, configuration is via environment variables. Copy `.env.example` to `.env` and fill in the values you need. For the Claude Code plugin, the same runtime values are provided through plugin user config and mapped to environment variables by `plugin/bin/dep-guard`.

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `SOCKET_API_TOKEN` | No | (empty) | Socket.dev API token for reputation checks (free tier). Without it, Layer 1 is skipped with a warning. |
| `MODAL_TOKEN_ID` | No | (empty) | Modal token ID for sandbox analysis. Required for sandbox-backed verification. |
| `MODAL_TOKEN_SECRET` | No | (empty) | Modal token secret paired with `MODAL_TOKEN_ID`. |
| `DEP_GUARD_SCORE_THRESHOLD` | No | `60` | Minimum Socket.dev score to allow a package. |
| `DEP_GUARD_LOG_DIR` | No | `~/.dep-guard/logs` | Directory for audit logs and sandbox results. |

**Python dependencies:** The core runtime uses stdlib plus `modal` (Steps 03-05 / plugin runtime). `rich` is optional for nicer progress output; if unavailable, the runtime falls back to plain stderr logging. No LLM API keys are required.

---

## Using as a Claude Code Plugin

Everything in `steps/` is the build-up. `plugin/` is the real install surface.

What the plugin gives you:

- intercepts package installs before they run on your host
- checks package reputation with Socket.dev
- runs the install in a Modal sandbox before allowing it locally
- keeps forensic logs in `~/.dep-guard/logs/`
- adds a `/dep-audit` command and a dependency-security skill inside Claude Code

### Step 1: Get your tokens

You need two free accounts. Do this before installing the plugin.

**Socket.dev** (reputation checks):
1. Go to [socket.dev](https://socket.dev) and sign up (free tier works)
2. Go to your dashboard → API Tokens → Create token
3. Copy the token (starts with `sktsec_`)

**Modal** (sandbox analysis):
1. Go to [modal.com](https://modal.com) and sign up (free tier works)
2. Run `modal token new` in your terminal (or go to Settings → API Tokens)
3. Copy the Token ID (starts with `ak-`) and Token Secret (starts with `as-`)

### Step 2: Add tokens to your shell

Add these lines to your `~/.zshrc` (or `~/.bashrc`):

```bash
export SOCKET_API_TOKEN="sktsec_your_token_here"
export MODAL_TOKEN_ID="ak-your_token_id_here"
export MODAL_TOKEN_SECRET="as-your_token_secret_here"
```

Then restart your terminal (or run `source ~/.zshrc`).

### Step 3: Install the plugin

Open Claude Code and run these commands:

```
/plugin marketplace add yongquantan/dependency-guard
/plugin install dependency-guard@dependency-guard
/reload-plugins
```

### Step 4: Test it

Ask Claude to install a known-malicious package:

```
install axios@1.14.1
```

You should see:
```
✗ DENY — axios: MALWARE
  Safe version: axios@1.14.0
```

Then try a safe package:

```
install axios@1.14.0
```

You should see the sandbox analysis run (spinners, file event monitoring, 0 signals) and the package installs normally.

### What happens under the hood

1. **First session after install** — DepGuard creates a Python venv at `~/.claude/plugins/data/dependency-guard-dependency-guard/.venv` and installs the Modal client. Takes ~30s, happens once.

2. **Every `npm install` / `pip install`** — the PreToolUse hook intercepts it:
   - Layer 1 (reputation): checks Socket.dev for malware flags and score. If blocked, suggests a safe version. Takes ~0.5s.
   - Layer 2 (sandbox): spins up a Modal container, runs the install there, monitors filesystem/network/processes with `sb.watch()`. If clean, allows on host. Takes ~10-20s.

3. **If tokens are missing** — the plugin tells you exactly what to set and where. It won't silently allow unverified installs.

### Local Plugin Development

```bash
claude --plugin-dir ./plugin
```

The plugin is self-contained:

- `plugin/.claude-plugin/plugin.json` is the marketplace manifest
- `plugin/hooks/hooks.json` wires SessionStart and PreToolUse
- `plugin/bin/dep-guard` is the launcher
- `plugin/runtime/` is the bundled security engine

The `supply-chain-review` skill is model-invoked — Claude automatically uses it when you ask about dependency security. The `/dep-audit` command triggers an on-demand security review.

### Codex Hook Status

Codex uses the same runtime through the shared launcher at `bin/dep-guard`, and the repo includes [`codex-hooks.json.example`](./codex-hooks.json.example) as a reference config. However, **Codex CLI hook integration is still in progress**.

What currently works:

- invoking `bin/dep-guard` directly
- sending a synthetic `PreToolUse` payload to the launcher
- reusing the same reputation + sandbox runtime as the Claude Code plugin

What is still unsettled:

- whether all local Codex execution paths reliably emit `PreToolUse`
- which Codex modes/surfaces actually honor repo-local `.codex/hooks.json`
- whether the current Codex CLI build fully supports this integration end to end

So for now:

1. Treat `codex-hooks.json.example` as an experimental starting point.
2. Treat the Claude Code plugin as the supported install surface.
3. Expect the Codex integration notes in this repo to change as the hook path stabilizes.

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

See [CONTRIBUTING.md](./CONTRIBUTING.md) for onboarding notes, contribution principles, and testing expectations.

Ideas for contribution:
- **Port to other agents** — Cursor `beforeShellExecution` hook implementation
- **Better package parsing** — The regex-based parser handles common cases but could be more robust for edge cases
- **Network analysis** — DNS monitoring inside the sandbox for more granular exfiltration detection
- **Evaluation suite** — Test against known-malicious package diffs to measure detection rate and false positive rate
- **Persistent forensics** — Store sandbox results in Modal volumes for cross-session analysis

---

## License

MIT. Use it, fork it, build on it.
