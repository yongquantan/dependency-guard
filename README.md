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

1. [Getting Started](#getting-started)
2. [Why This Exists](#why-this-exists)
3. [How It Works](#how-it-works)
4. [Building from Primitives](#building-from-primitives)
5. [Configuration](#configuration)
6. [Limitations](#limitations)
7. [Prior Art](#prior-art)
8. [Contributing](#contributing)

---

## Getting Started

Everything in `steps/` is the educational build-up. `plugin/` is the real install surface.

What the plugin gives you:

- Intercepts package installs before they run on your host
- Checks package reputation with Socket.dev
- Runs the install in a Modal sandbox before allowing it locally
- Keeps forensic logs in `~/.dep-guard/logs/`
- Adds a `/dep-audit` command and a dependency-security skill inside Claude Code

### Prerequisites

You need the following tools installed:

- **Python 3.9+** and [**uv**](https://docs.astral.sh/uv/) (Python package manager)
- **jq** (JSON processor — `brew install jq` / `apt install jq`)
- [**Socket CLI**](https://www.npmjs.com/package/@socketsecurity/cli) — `npm install -g @socketsecurity/cli`
- [**Modal CLI**](https://modal.com/docs/guide/modal-user-account-setup) — `uv tool install modal` or `pip install modal`

### Step 1: Authenticate via CLIs

Both services have free tiers. The CLIs handle token storage automatically — no need to manually copy-paste tokens into your shell profile.

**Socket.dev** (reputation checks):
```bash
socket login
# Prompts for your API key — grab one from https://socket.dev -> Dashboard -> API Tokens
# Stores the token locally so you don't have to manage it manually
```

Then add the token to your shell so the plugin can find it:
```bash
echo 'export SOCKET_API_TOKEN="sktsec_your_token_here"' >> ~/.zshrc
```

**Modal** (sandbox analysis):
```bash
modal setup
# Opens your browser, authenticates, and stores credentials at ~/.modal.toml
# No environment variables needed — the Modal SDK reads ~/.modal.toml automatically
```

> **Why CLIs instead of manual tokens?** `modal setup` opens a browser and handles the entire auth flow in one command — no token IDs or secrets to copy. `socket login` stores your API key locally so the CLI remembers it. Both are faster than navigating dashboards and editing shell profiles.

### Step 2: Install the plugin

Open Claude Code and run these commands:

```
/plugin marketplace add yongquantan/dependency-guard
/plugin install dependency-guard@dependency-guard
/reload-plugins
```

### Step 3: Test it

Ask Claude to install a known-malicious package:

```
install axios@1.14.1
```

You should see:
```
DENY — axios: MALWARE
  Safe version: axios@1.14.0
```

Then try a safe package:

```
install axios@1.14.0
```

You should see the sandbox analysis run (spinners, file event monitoring, 0 signals) and the package installs normally.

NOTE: As of 5 April 2026 `axios@1.14.1` is pulled from the npm registry. Any downloads will re-target towards a safe stable version; this test is meant to trigger the Socket.dev reputation gate only.

### What happens under the hood

1. **First session after install** — DepGuard creates a Python venv at `~/.claude/plugins/data/dependency-guard-dependency-guard/.venv` and installs the Modal client. Takes ~30s, happens once.

2. **Every `npm install` / `pip install`** — the PreToolUse hook intercepts it:
   - Layer 1 (reputation): checks Socket.dev for malware flags and score. If blocked, suggests a safe version. Takes ~0.5s.
   - Layer 2 (sandbox): spins up a Modal container, runs the install there, monitors filesystem/network/processes with `sb.watch()`. If clean, allows on host. Takes ~10-20s.

3. **If tokens are missing** — the plugin tells you exactly what to set up and where. It won't silently allow unverified installs. Run `modal setup` and `socket login` to fix.

---

## Why This Exists

DepGuard is a **hook-based dependency security plugin** for AI coding agents. It plugs into agent runtimes like Claude Code, intercepts package install commands, and adds two protections before anything runs on your host:

- **Reputation gating** via Socket.dev
- **Behavioral sandbox analysis** via Modal

### The threat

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

Most existing tools cover reputation checks (known-bad packages, typosquats). **This repo builds the sandbox layer** — behavioral analysis that catches what reputation databases don't know about yet. The key insight: run the install in a disposable container *first*, analyze the behavioral signals, and only allow it on your host if it's clean.

---

## How It Works

The entire defense runs as a single **PreToolUse** hook. No PostToolUse needed — the sandbox runs the install before the host, not after.

### The layer stack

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

Each layer is independently useful. Layer 0 + Layer 1 is already a meaningful security posture. Layer 2 catches what Layer 1 misses (zero-days, packages not yet flagged).

### The pipeline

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

The pattern is portable across agents — Codex CLI uses a similar JSON wire format and hook model, and Cursor exposes `beforeShellExecution` hooks. The *principle* (intercept, check, sandbox, classify) applies to any AI coding agent; only the hook wiring changes.

---

## Building from Primitives

Each step is a **self-contained folder** in `steps/`. Steps 01-05 each have their own `hook.sh` and Python modules so you can run them directly while learning. The downloadable Claude Code plugin lives in `plugin/`. Files evolve across steps (same names, more functionality) and new files appear as layers are added.

All steps support **npm, yarn, pnpm, bun** (Node.js) and **pip, pip3, uv** (Python).

```
  01 bare-hook         <- Foundation: "here's how hooks work"
  02 reputation-gate   <- Primitive A: external data (Socket.dev score + malware flags + safe version)
  03 modal-sandbox     <- Primitive B: isolation (Modal containers)
  04 sandbox-analysis  <- Builds on 03: adds sb.watch() behavioral analysis inside the sandbox
  05 pipeline          <- Composes 02 + 04 into one entry point
```

---

### Step 1: The Bare Hook

> `steps/01-bare-hook/` — Intercept every install command, log it, let it through.

The PreToolUse hook receives the full tool call as JSON on stdin. We pattern-match on the command and log it.

```bash
# steps/01-bare-hook/hook.sh (key lines)
INPUT=$(cat)
COMMAND=$(echo "$INPUT" | jq -r '.tool_input.command // empty')

if echo "$COMMAND" | grep -qE '(npm|yarn|pnpm|bun)\s+(install|add|i)\b|pip3?\s+install\b|uv\s+(pip\s+install|add)\b'; then
    echo "[dep-guard] $(date -Iseconds) INSTALL: $COMMAND" >> "$LOG_DIR/installs.log"
    exit 0  # Allow
fi
exit 0  # Not an install command, pass through
```

**What you learn:** How Claude Code hooks receive data (JSON on stdin), how exit codes control behavior (0 = allow, 2 = deny), and the bare minimum needed to intercept package installs.

---

### Step 2: Reputation Gating

> `steps/02-reputation-gate/` — Check package reputation via Socket.dev before allowing the install. Block if below threshold.

The hook.sh pipes JSON to `reputation_gate.py`, which parses the install command and queries Socket.dev.

```python
# steps/02-reputation-gate/reputation_gate.py (key functions)
def parse_install_command(command: str) -> List[Dict[str, str]]:
    """Extract ecosystem + package + version from install commands."""
    ...

def check_socket_score(ecosystem: str, name: str, version: str) -> Dict:
    """Query Socket.dev for package risk score."""
    ...

# Decision: critical alerts or score < threshold -> DENY
if blocked:
    output = {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }}
    json.dump(output, sys.stdout)
```

**What you learn:** How to deny tool calls with structured JSON output, how to integrate external APIs into a hook, and the guide pattern. This catches *known-bad* packages but cannot catch zero-days.

---

### Step 3: Modal Sandbox Basics

> `steps/03-modal-sandbox/` — Run the install in an ephemeral Modal sandbox. Report pass/fail. No analysis yet.

Instead of installing directly on your machine, the install runs inside a Modal sandbox (gVisor container) first.

```python
# steps/03-modal-sandbox/sandbox.py (key function)
def run_in_sandbox(command: str, cwd: str, ecosystem: str) -> Dict[str, Any]:
    sb = modal.Sandbox.create(app=app, image=image, timeout=SANDBOX_TIMEOUT)
    try:
        proc = sb.exec("bash", "-c", "cd /workspace && {} 2>&1 | tail -200".format(command))
        proc.wait()
        if proc.returncode != 0:
            return {"decision": "deny", "reason": "Install failed in sandbox ..."}
        return {"decision": "allow", "reason": "Install succeeded in sandbox."}
    finally:
        sb.terminate()
```

**What you learn:** How to create Modal sandboxes, copy project files into them, exec commands, and make decisions based on results.

---

### Step 4: Sandbox Behavioral Analysis

> `steps/04-sandbox-analysis/` — Full behavioral analysis inside the sandbox: filesystem diff, network monitoring, process checking, decision engine.

This is the **core contribution** of the repo. The sandbox runs the install, then a battery of checks analyze what happened inside:

```python
# steps/04-sandbox-analysis/ (split by concern)
WATCHED_DIRS = ["/tmp", "/var/tmp", "/root", "/etc", "/opt", "/dev/shm"]

def collect_signals(artifacts, ecosystem, exec_fn) -> list[dict]:
    signals = analyze_watch_events(artifacts.watch_events)
    signals.extend(collect_process_signals(...))
    signals.extend(collect_network_signals(exec_fn))
    signals.extend(collect_script_signals(ecosystem, exec_fn))
    return signals

def make_decision(signals) -> dict:
    """Any critical -> DENY. 2+ high -> DENY. 1 high -> WARN. None -> ALLOW."""
    ...
```

**What you learn:** The analyze-before-execute pattern (instead of the old detect-after-damage approach), how to build a multi-signal decision engine, and what behavioral indicators distinguish legitimate installs from compromised ones.

---

### Step 5: The Composed Pipeline

> `steps/05-pipeline/` — Single entry point that composes reputation + sandbox with fail-safe parsing and structured audit logging.

```python
# steps/05-pipeline/pipeline.py (architecture)
def main():
    packages = parse_install_command(command)

    # Fail-safe: if we detect an install but can't parse packages,
    # sandbox it anyway instead of silently disengaging
    if not packages:
        progress.warn("Could not parse packages — running sandbox anyway")

    # Layer 1: Reputation gating (fast, cheap)
    for pkg in packages:
        result = check_socket_score(pkg["ecosystem"], pkg["name"], pkg["version"])
        if result.get("is_malware"):
            safe_ver = get_safe_version(pkg["ecosystem"], pkg["name"])
            # DENY with: "axios@1.14.1 is malware. Use axios@1.14.0 instead."

    # Layer 2: Modal sandbox analysis (the main event)
    sandbox_result = run_in_sandbox(command, cwd, ecosystem)

    # Output decision: ALLOW / WARN / DENY
    # Write forensic audit log
```

**What you learn:** How to compose multiple guardrail layers into a single pipeline, fail-safe design (never silently disengage), and how reputation + sandbox cover different time windows (known threats vs zero-days).

---

## Configuration

### Authentication

There are two ways to provide credentials, depending on how you're using DepGuard:

| Context | Socket.dev | Modal |
|---------|-----------|-------|
| **Claude Code plugin** | `socket login` + export `SOCKET_API_TOKEN` in shell profile, or set via plugin config prompt | `modal setup` (stores credentials in `~/.modal.toml`, auto-detected by the SDK) |
| **Local dev / Codex hooks** | `export SOCKET_API_TOKEN="..."` in `.env` or shell profile | `modal setup`, or explicit `MODAL_TOKEN_ID` / `MODAL_TOKEN_SECRET` env vars |

The plugin launcher (`plugin/bin/dep-guard`) resolves tokens in this order:
1. Claude Code plugin user config (`CLAUDE_PLUGIN_OPTION_*`)
2. Environment variables already set
3. Shell profile (`~/.zshrc` / `~/.bashrc`) via grep

For Modal, the SDK checks `~/.modal.toml` first (written by `modal setup`), then falls back to `MODAL_TOKEN_ID` / `MODAL_TOKEN_SECRET` env vars. **Most users only need to run `modal setup` once** — no env vars required.

### Environment variables

For local/Codex setup, you can also configure via environment variables. Copy `.env.example` to `.env` and fill in the values you need.

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `SOCKET_API_TOKEN` | No | (empty) | Socket.dev API token for reputation checks (free tier). Without it, Layer 1 is skipped with a warning. |
| `MODAL_TOKEN_ID` | No | (empty) | Modal token ID for sandbox analysis. Not needed if you ran `modal setup`. |
| `MODAL_TOKEN_SECRET` | No | (empty) | Modal token secret paired with `MODAL_TOKEN_ID`. Not needed if you ran `modal setup`. |
| `DEP_GUARD_SCORE_THRESHOLD` | No | `60` | Minimum Socket.dev score to allow a package. |
| `DEP_GUARD_LOG_DIR` | No | `~/.dep-guard/logs` | Directory for audit logs and sandbox results. |

**Python dependencies:** The core runtime uses stdlib plus `modal` (Steps 03-05 / plugin runtime). `rich` is optional for nicer progress output; if unavailable, the runtime falls back to plain stderr logging. No LLM API keys are required.

---

## Limitations

Dependency Guard's sandbox catches **behavioral compromise indicators** — unexpected file writes, network connections, background processes, and suspicious install scripts. The Modal sandbox significantly reduces the attack surface compared to host-only analysis, but it does **not** catch:

- **In-memory-only attacks** — a malicious script that reads credentials, exfiltrates them over HTTPS to a host on the registry allowlist, and exits without writing to disk or leaving a process.
- **Delayed activation** — attacks that install benign-looking code which activates later (e.g., via a cron job or `.pth` file that only triggers on import).
- **Sandbox evasion** — malware that detects it's running in a container and behaves benignly, only activating on real hosts.
- **Registry allowlist bypass** — network exfiltration to domains that look like legitimate registries or use DNS tunneling.

**Recommendation:** Pair DepGuard with an EDR (SentinelOne, CrowdStrike, Elastic Defend) for host-level behavioral detection. DepGuard is a defense-in-depth layer, not a standalone solution.

---

## Prior Art

This repo stands on the shoulders of people who caught real attacks and shared their methods:

- **Joe Desimone (Elastic Security Labs)** — Built the [supply-chain-monitor](https://github.com/elastic/supply-chain-monitor) that caught the axios compromise. His [write-up](https://www.elastic.co/security-labs/how-we-caught-the-axios-supply-chain-attack) is essential reading.
- **Callum McMahon (FutureSearch)** — Discovered the litellm compromise while testing a Cursor MCP plugin.
- **SentinelOne** — Their behavioral AI caught the litellm RAT when Claude Code installed it on a developer's machine.
- **attach-guard** — A Claude Code plugin by Hammad Tariq that gates installs on Socket.dev scores. Covers Layer 1. This repo adds Layer 2 (sandbox). The two are complementary.
- **Latio (secure-supply-chain-skills)** — A Claude Code skill for auditing and hardening supply chain configurations. Different focus (repo-level hardening vs. real-time install interception).
- **Cognition (Devin)** — Takes a fundamentally different approach: runs in an isolated Devbox VM where a compromised package can't reach host credentials. The sandbox *is* the defense. DepGuard bridges the gap by adding sandboxes to local agent workflows.

---

## Contributing

This is an educational repo first and a tool second. Contributions that improve the teaching are as valuable as contributions that improve the code. See [CONTRIBUTING.md](./CONTRIBUTING.md) for onboarding notes, contribution principles, and testing expectations.

### Dev setup

```bash
git clone https://github.com/yongquantan/dependency-guard.git
cd dependency-guard
uv sync --extra dev

# Authenticate with Modal (required for Steps 03-05)
modal setup

# Authenticate with Socket.dev (required for Step 02+)
socket login
export SOCKET_API_TOKEN="sktsec_your_token_here"  # add to ~/.zshrc for persistence

# Run tests
uv run pytest -v

# Lint and type check
uv run ruff check .
uv run ty check
```

### Local plugin development

```bash
claude --plugin-dir ./plugin
```

The plugin is self-contained: `plugin/.claude-plugin/plugin.json` is the marketplace manifest, `plugin/hooks/hooks.json` wires SessionStart and PreToolUse, `plugin/bin/dep-guard` is the launcher, and `plugin/runtime/` is the bundled security engine. The `supply-chain-review` skill is model-invoked. The `/dep-audit` command triggers an on-demand security review.

### Codex CLI hooks

Codex uses the same runtime through the shared launcher at `bin/dep-guard`, and the repo includes [`codex-hooks.json.example`](./codex-hooks.json.example) as a reference config. However, **Codex CLI hook integration is still in progress** — local Codex hook behavior is not yet consistent enough for production use. Treat the Claude Code plugin as the supported install surface.

### Ideas for contribution

- **Port to other agents** — Cursor `beforeShellExecution` hook implementation
- **Better package parsing** — More robust edge case handling beyond the current regex-based parser
- **Network analysis** — DNS monitoring inside the sandbox for finer-grained exfiltration detection
- **Evaluation suite** — Test against known-malicious package diffs to measure detection rate and false positive rate
- **Persistent forensics** — Store sandbox results in Modal volumes for cross-session analysis

---

## License

MIT. Use it, fork it, build on it.
