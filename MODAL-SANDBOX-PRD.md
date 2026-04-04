# PRD: DepGuard — Supply Chain Behavioral Analysis Using Modal Sandboxes + Codex Hooks

## Document Status

| Field | Value |
|-------|-------|
| **Author** | — |
| **Date** | April 3, 2026 |
| **Status** | Draft |
| **Target Audience** | Security-conscious engineering teams managing JS/Python ecosystems |

---

## 1. Problem Statement

On March 31, 2026, a DPRK-linked attacker published trojanized versions of `axios` (1.14.1, 0.30.4) to npm via a hijacked maintainer account. The malicious `postinstall` hook dropped a cross-platform RAT that executed **1.1 seconds into `npm install`** — before dependency resolution even completed. The attack window was 3 hours and 8 minutes.

Every AI coding agent — Claude Code, Codex, Cursor, Cline — auto-approves `npm install`. Every one of them would have been compromised.

**Static analysis (Layer 1)** could have caught this specific attack (new dependency in a patch release, obfuscated postinstall script, missing provenance attestation). But static analysis alone cannot catch sophisticated payloads hidden in native addons, wasm blobs, or time-delayed triggers.

**This PRD defines Layer 2: behavioral analysis via sandboxed execution** — running `npm install` (or `pip install`, `cargo build`, etc.) inside an ephemeral container, snapshotting the filesystem before and after, monitoring network activity, and flagging anomalous behavior.

---

## 2. Solution Overview

DepGuard is a Codex hook + Modal sandbox pipeline that intercepts package install commands, runs them in an isolated container, captures behavioral signals, and either allows or blocks the command from running on the host machine.

```
Developer runs `npm install` via Codex CLI
        │
        ▼
┌─────────────────────────────┐
│  Codex PreToolUse Hook      │  Intercepts `npm install` commands
│  (hooks.json → depguard.py) │  before they execute on host
└─────────┬───────────────────┘
          │
          ▼
┌─────────────────────────────┐
│  Modal Sandbox              │  Ephemeral container with:
│  (depguard-sandbox)         │  • Node.js + npm pre-installed
│                             │  • Network monitoring (tcpdump)
│                             │  • Filesystem snapshotting
│                             │  • 5-minute timeout
└─────────┬───────────────────┘
          │
          ▼
┌─────────────────────────────┐
│  Analysis Engine            │  Compares before/after snapshots:
│  (diff + heuristics + LLM)  │  • New files outside node_modules/?
│                             │  • Outbound network connections?
│                             │  • Processes spawned by postinstall?
│                             │  • Binary writes to system paths?
└─────────┬───────────────────┘
          │
          ▼
┌─────────────────────────────┐
│  Decision                   │  ALLOW → Codex proceeds with install
│                             │  DENY  → Hook returns exit 2, blocks
│                             │  WARN  → Hook returns systemMessage
└─────────────────────────────┘
```

---

## 3. Architecture

### 3.1 Component 1: Codex Hook (PreToolUse)

**File:** `~/.codex/hooks.json`

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "python3 ~/.codex/hooks/depguard_pre.py",
            "timeout": 300,
            "statusMessage": "🔍 DepGuard: Analyzing dependencies in sandbox..."
          }
        ]
      }
    ]
  }
}
```

**Hook script:** `~/.codex/hooks/depguard_pre.py`

The hook receives JSON on stdin with `tool_input.command` containing the shell command Codex is about to run. The script:

1. **Parses the command** to detect install commands:
   - `npm install`, `npm ci`, `npm i`, `npm add`
   - `yarn install`, `yarn add`
   - `pnpm install`, `pnpm add`
   - `pip install`, `pip3 install`
   - `cargo build`, `cargo install`
2. **If not an install command** → exit 0 (passthrough, no interference)
3. **If install command detected** → spawns a Modal sandbox, runs the install there, analyzes results
4. **Returns decision** via JSON on stdout:

```python
import json
import sys
import subprocess
import re

INSTALL_PATTERNS = [
    r"^(npm|npx)\s+(install|ci|i|add)\b",
    r"^yarn\s+(install|add)\b",
    r"^pnpm\s+(install|add)\b",
    r"^pip3?\s+install\b",
    r"^cargo\s+(build|install)\b",
]

def main():
    hook_input = json.load(sys.stdin)
    command = hook_input.get("tool_input", {}).get("command", "")
    cwd = hook_input.get("cwd", ".")

    # Check if this is an install command
    is_install = any(re.search(p, command.strip()) for p in INSTALL_PATTERNS)
    if not is_install:
        sys.exit(0)  # Not an install command, allow through

    # Run sandboxed analysis
    result = subprocess.run(
        ["python3", "~/.codex/hooks/depguard_sandbox.py", "--command", command, "--cwd", cwd],
        capture_output=True, text=True, timeout=280
    )

    if result.returncode == 0:
        analysis = json.loads(result.stdout)
    else:
        # Sandbox failed — warn but don't block
        json.dump({
            "systemMessage": f"⚠️ DepGuard sandbox analysis failed: {result.stderr[:200]}"
        }, sys.stdout)
        sys.exit(0)

    if analysis["decision"] == "deny":
        # Block the command
        json.dump({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": analysis["reason"]
            }
        }, sys.stdout)
        sys.exit(0)
    elif analysis["decision"] == "warn":
        json.dump({
            "systemMessage": f"⚠️ DepGuard: {analysis['reason']}"
        }, sys.stdout)
        sys.exit(0)
    else:
        sys.exit(0)  # Allow

if __name__ == "__main__":
    main()
```

### 3.2 Component 2: Modal Sandbox Runner

**File:** `~/.codex/hooks/depguard_sandbox.py`

This is the core analysis engine. It:

1. Creates a Modal Sandbox with a Node.js image
2. Syncs the project's `package.json` and `package-lock.json` (or equivalent) into the sandbox
3. Takes a **filesystem snapshot** of `/root` and `/tmp` (pre-install baseline)
4. Runs the install command
5. Takes a **post-install filesystem snapshot**
6. Captures network activity
7. Diffs the two snapshots
8. Runs heuristic + LLM analysis on the diff
9. Returns a decision

```python
import modal
import json
import argparse
import os
import difflib

# --- Modal setup ---
app = modal.App.lookup("depguard", create_if_missing=True)

NODE_IMAGE = (
    modal.Image.debian_slim()
    .apt_install("curl", "tcpdump", "procps", "git", "diffutils", "findutils")
    .run_commands(
        "curl -fsSL https://deb.nodesource.com/setup_22.x | bash -",
        "apt-get install -y nodejs",
    )
)

def run_sandboxed_install(command: str, cwd: str) -> dict:
    """
    Run an install command in a Modal sandbox and analyze the results.
    
    Returns: { "decision": "allow"|"warn"|"deny", "reason": str, "signals": [...] }
    """
    
    sb = modal.Sandbox.create(
        app=app,
        image=NODE_IMAGE,
        timeout=300,            # 5-minute max lifetime
        block_network=False,    # We WANT network access to observe behavior
        workdir="/workspace",
    )

    try:
        signals = []

        # --- Step 1: Sync project files into sandbox ---
        lockfiles = ["package.json", "package-lock.json", "yarn.lock", 
                      "pnpm-lock.yaml", ".npmrc", ".nvmrc"]
        for f in lockfiles:
            local_path = os.path.join(cwd, f)
            if os.path.exists(local_path):
                sb.filesystem.copy_from_local(local_path, f"/workspace/{f}")

        # --- Step 2: Pre-install filesystem snapshot ---
        # Record all files outside /workspace before install
        pre_snapshot = sb.exec(
            "find", "/", "-not", "-path", "/proc/*", 
            "-not", "-path", "/sys/*",
            "-not", "-path", "/dev/*",
            "-not", "-path", "/workspace/node_modules/*",
            "-newer", "/workspace/package.json",
            "-type", "f",
            timeout=30
        )
        pre_files = set(pre_snapshot.stdout.read().strip().split("\n"))

        # --- Step 3: Start network capture ---
        tcpdump_proc = sb.exec(
            "bash", "-c",
            "tcpdump -i any -nn -q 'not port 22' -w /tmp/capture.pcap &"
            " echo $! > /tmp/tcpdump.pid",
            timeout=5
        )
        tcpdump_proc.wait()

        # --- Step 4: Run the install command ---
        install_proc = sb.exec(
            "bash", "-c",
            f"cd /workspace && {command} 2>&1 | head -500",
            timeout=180
        )
        install_stdout = install_proc.stdout.read()
        install_exit = install_proc.returncode

        # --- Step 5: Kill tcpdump, read capture ---
        sb.exec("bash", "-c", "kill $(cat /tmp/tcpdump.pid) 2>/dev/null || true", timeout=5).wait()

        # --- Step 6: Post-install analysis ---

        # 6a. Check for new files OUTSIDE node_modules
        post_snapshot = sb.exec(
            "bash", "-c",
            "find / -not -path '/proc/*' -not -path '/sys/*' "
            "-not -path '/dev/*' -not -path '/workspace/node_modules/*' "
            "-newer /workspace/package.json -type f 2>/dev/null",
            timeout=30
        )
        post_files = set(post_snapshot.stdout.read().strip().split("\n"))
        new_outside_files = post_files - pre_files - {""}

        suspicious_paths = []
        for f in new_outside_files:
            # Files written to system directories are suspicious
            if any(f.startswith(p) for p in [
                "/Library/", "/usr/local/bin/", "/tmp/", "/var/",
                "/root/", "/home/", "/etc/"
            ]):
                suspicious_paths.append(f)

        if suspicious_paths:
            signals.append({
                "type": "filesystem_write_outside_workspace",
                "severity": "high",
                "detail": f"Install wrote files outside node_modules: {suspicious_paths[:10]}"
            })

        # 6b. Check for postinstall scripts that spawned background processes
        orphan_check = sb.exec(
            "bash", "-c",
            "ps aux | grep -v 'ps aux' | grep -v grep | grep -v bash",
            timeout=10
        )
        running_procs = orphan_check.stdout.read().strip()
        if running_procs and len(running_procs.split("\n")) > 1:
            signals.append({
                "type": "background_process_after_install",
                "severity": "critical",
                "detail": f"Processes still running after install:\n{running_procs[:500]}"
            })

        # 6c. Analyze network capture
        pcap_analysis = sb.exec(
            "bash", "-c",
            "tcpdump -r /tmp/capture.pcap -nn -q 2>/dev/null | "
            "grep -v 'registry.npmjs.org' | "
            "grep -v 'registry.yarnpkg.com' | "
            "grep -v 'registry.npmmirror.com' | "
            "head -50",
            timeout=15
        )
        unexpected_network = pcap_analysis.stdout.read().strip()
        if unexpected_network:
            signals.append({
                "type": "unexpected_network_connections",
                "severity": "critical",
                "detail": f"Non-registry network activity during install:\n{unexpected_network[:500]}"
            })

        # 6d. Check for new executables
        new_executables = sb.exec(
            "bash", "-c",
            "find / -not -path '/proc/*' -not -path '/sys/*' "
            "-not -path '/dev/*' -not -path '/workspace/node_modules/.bin/*' "
            "-not -path '/usr/bin/*' -not -path '/usr/sbin/*' "
            "-newer /workspace/package.json "
            "-type f -executable 2>/dev/null",
            timeout=15
        )
        new_execs = new_executables.stdout.read().strip()
        if new_execs:
            signals.append({
                "type": "new_executable_created",
                "severity": "high",
                "detail": f"New executable files created during install:\n{new_execs[:300]}"
            })

        # 6e. Check for new postinstall dependencies not in previous lockfile
        new_deps = sb.exec(
            "bash", "-c",
            "cd /workspace && npm ls --all --json 2>/dev/null | "
            "python3 -c 'import sys,json; "
            "d=json.load(sys.stdin); "
            "deps=list(d.get(\"dependencies\",{}).keys()); "
            "print(chr(10).join(deps))' 2>/dev/null || true",
            timeout=30
        )
        dep_list = new_deps.stdout.read().strip()

        # --- Step 7: Decision ---
        decision = make_decision(signals)

        return {
            "decision": decision["action"],
            "reason": decision["reason"],
            "signals": signals,
            "install_exit_code": install_exit,
            "dependency_count": len(dep_list.split("\n")) if dep_list else 0,
        }

    finally:
        sb.terminate()
        sb.detach()


def make_decision(signals: list) -> dict:
    """
    Heuristic decision engine.
    
    Rules:
    - Any "critical" signal → DENY
    - 2+ "high" signals → DENY
    - 1 "high" signal → WARN
    - No signals → ALLOW
    """
    critical = [s for s in signals if s["severity"] == "critical"]
    high = [s for s in signals if s["severity"] == "high"]

    if critical:
        return {
            "action": "deny",
            "reason": (
                f"🚨 BLOCKED: {len(critical)} critical signal(s) detected during "
                f"sandboxed install.\n\n"
                + "\n".join(f"• [{s['type']}] {s['detail']}" for s in critical[:3])
                + "\n\nThe install command was NOT executed on your machine."
            )
        }
    elif len(high) >= 2:
        return {
            "action": "deny",
            "reason": (
                f"🚨 BLOCKED: {len(high)} high-severity signals detected.\n\n"
                + "\n".join(f"• [{s['type']}] {s['detail']}" for s in high[:3])
            )
        }
    elif high:
        return {
            "action": "warn",
            "reason": (
                f"⚠️ {len(high)} signal(s) detected during sandboxed install:\n"
                + "\n".join(f"• [{s['type']}] {s['detail']}" for s in high)
                + "\n\nProceeding, but review the above."
            )
        }
    else:
        return {"action": "allow", "reason": "No suspicious behavior detected."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--command", required=True)
    parser.add_argument("--cwd", required=True)
    args = parser.parse_args()

    result = run_sandboxed_install(args.command, args.cwd)
    print(json.dumps(result))
```

### 3.3 Component 3: Filesystem Snapshot Diffing (Enhanced Mode)

For **scheduled baseline builds** (not per-PR, but weekly), use Modal's `snapshot_filesystem()` to create persistent snapshots and diff against previous baselines.

```python
import modal

app = modal.App.lookup("depguard-baselines", create_if_missing=True)
snapshot_store = modal.Dict.from_name("depguard-snapshots", create_if_missing=True)

NODE_IMAGE = (
    modal.Image.debian_slim()
    .apt_install("curl")
    .run_commands("curl -fsSL https://deb.nodesource.com/setup_22.x | bash -",
                  "apt-get install -y nodejs")
)

def baseline_project(project_id: str, package_json_path: str):
    """
    Create a behavioral baseline of a project's dependency tree.
    
    Run weekly via cron. Compares current install behavior against 
    the previous week's snapshot.
    """
    sb = modal.Sandbox.create(app=app, image=NODE_IMAGE, timeout=600, workdir="/workspace")
    
    try:
        # Copy project files
        sb.filesystem.copy_from_local(package_json_path, "/workspace/package.json")
        lock_path = package_json_path.replace("package.json", "package-lock.json")
        if os.path.exists(lock_path):
            sb.filesystem.copy_from_local(lock_path, "/workspace/package-lock.json")
        
        # Run clean install
        p = sb.exec("bash", "-c", "cd /workspace && npm ci --ignore-scripts", timeout=120)
        p.wait()
        
        # Snapshot the filesystem (this is an Image — persistent, diffable)
        current_snapshot = sb.snapshot_filesystem()
        current_snapshot_id = current_snapshot.object_id
        
        # Compare against previous baseline
        prev_snapshot_id = snapshot_store.get(project_id, None)
        
        if prev_snapshot_id:
            # Create a second sandbox from the previous snapshot
            prev_image = modal.Image.from_id(prev_snapshot_id)
            sb_prev = modal.Sandbox.create(app=app, image=prev_image, timeout=60)
            
            # Diff the dependency trees
            prev_deps = sb_prev.exec(
                "bash", "-c",
                "cd /workspace && npm ls --all --parseable 2>/dev/null | sort"
            )
            curr_deps = sb.exec(
                "bash", "-c",
                "cd /workspace && npm ls --all --parseable 2>/dev/null | sort"
            )
            
            prev_dep_list = prev_deps.stdout.read().strip().split("\n")
            curr_dep_list = curr_deps.stdout.read().strip().split("\n")
            
            added = set(curr_dep_list) - set(prev_dep_list)
            removed = set(prev_dep_list) - set(curr_dep_list)
            
            sb_prev.terminate()
            sb_prev.detach()
            
            if added or removed:
                # Flag for review
                return {
                    "status": "changed",
                    "added": list(added)[:50],
                    "removed": list(removed)[:50],
                    "current_snapshot_id": current_snapshot_id,
                    "previous_snapshot_id": prev_snapshot_id,
                }
        
        # Store current as new baseline
        snapshot_store[project_id] = current_snapshot_id
        
        return {
            "status": "baselined",
            "snapshot_id": current_snapshot_id,
        }
    
    finally:
        sb.terminate()
        sb.detach()
```

### 3.4 Component 4: Codex Exec Policy Rules (Defense-in-Depth)

**File:** `~/.codex/rules/depguard.rules`

Even if the hook fails or is bypassed, exec policy rules add a second layer:

```starlark
# DepGuard exec policy rules
# These work alongside the PreToolUse hook for defense-in-depth.

# Prompt before any npm install (hook should handle this, but belt-and-suspenders)
prefix_rule(
    pattern = ["npm", ["install", "ci", "i", "add"]],
    decision = "prompt",
    justification = "Package installs are analyzed by DepGuard. If the hook didn't fire, manual approval required.",
    match = [
        "npm install",
        "npm ci",
        "npm i express",
        "npm add lodash",
    ],
    not_match = [
        "npm test",
        "npm run build",
        "npm start",
    ],
)

# Same for yarn
prefix_rule(
    pattern = ["yarn", ["install", "add"]],
    decision = "prompt",
    justification = "Package installs are analyzed by DepGuard.",
    match = ["yarn install", "yarn add react"],
)

# Same for pnpm
prefix_rule(
    pattern = ["pnpm", ["install", "add"]],
    decision = "prompt",
    justification = "Package installs are analyzed by DepGuard.",
)

# Same for pip
prefix_rule(
    pattern = [["pip", "pip3"], "install"],
    decision = "prompt",
    justification = "Package installs are analyzed by DepGuard.",
    match = ["pip install requests", "pip3 install -r requirements.txt"],
)

# Block curl piped to bash (common attack vector)
prefix_rule(
    pattern = ["curl"],
    decision = "prompt",
    justification = "Network downloads should be reviewed. Consider using DepGuard sandbox.",
)

# Block direct execution of postinstall-like scripts
prefix_rule(
    pattern = ["node", "setup.js"],
    decision = "forbidden",
    justification = "Direct execution of setup scripts is blocked. Use npm install which routes through DepGuard.",
)
```

---

## 4. Detection Capabilities

### 4.1 What DepGuard Catches

| Signal | Detection Method | Axios Attack? |
|--------|-----------------|---------------|
| **Outbound C2 connection** | tcpdump captures non-registry network traffic | ✅ `sfrclak.com:8000` at T+1.1s |
| **File writes outside `node_modules/`** | Pre/post filesystem diff | ✅ RAT written to `/Library/Caches/`, `/tmp/`, `%PROGRAMDATA%` |
| **Background processes after install** | `ps aux` check post-install | ✅ `nohup` detached RAT process |
| **New executables created** | `find -executable` diff | ✅ RAT binaries |
| **New transitive dependencies** | `npm ls --all` diff against lockfile | ✅ `plain-crypto-js` added |
| **Obfuscated postinstall scripts** | LLM analysis of `setup.js` content (optional Layer 1) | ✅ Base64 + XOR obfuscation |

### 4.2 What DepGuard Does NOT Catch

| Attack Vector | Why | Mitigation |
|--------------|-----|-----------|
| **Time-delayed payloads** (execute after 24h) | Sandbox lifetime is 5 min | Layer 3 (OS-level enforcement) |
| **Sandbox detection** (check for container indicators) | Attacker checks `/proc/1/cgroup`, hostname patterns | Use Modal's standard images that look like real systems |
| **DNS-only exfiltration** | tcpdump captures this but analysis may miss encoded DNS queries | Add DNS-specific analysis |
| **Legitimate postinstall with unusual but benign behavior** | False positive risk | Tunable severity thresholds + allowlisting known packages |

---

## 5. Modal API Surface Used

| API | Method | Purpose | Status |
|-----|--------|---------|--------|
| `Sandbox.create()` | Create ephemeral container | Core isolation | **Stable** |
| `sb.exec()` | Run commands inside sandbox | Install + analysis | **Stable** |
| `sb.filesystem.copy_from_local()` | Sync project files into sandbox | Setup | **Beta** |
| `sb.filesystem.read_text()` | Read analysis results | Output | **Beta** |
| `sb.snapshot_filesystem()` | Full filesystem snapshot → Image | Weekly baselines | **Stable** |
| `sb.snapshot_directory()` | Directory-level snapshot | Targeted snapshots | **Beta** (30-day TTL) |
| `Sandbox.from_id()` | Reconnect to running sandbox | Pool management | **Stable** |
| `Image.from_id()` | Restore from snapshot | Baseline comparison | **Stable** |
| `modal.Dict` | Persistent key-value store | Snapshot ID storage | **Stable** |
| `block_network` | Container network isolation | Optional full lockdown | **Stable** |
| `_experimental_snapshot()` | Full memory snapshot | Session resume (future) | **Alpha** (7-day TTL) |

### Modal Snapshot Types — Which to Use When

| Type | What It Captures | Persistence | Use Case |
|------|-----------------|-------------|----------|
| **`snapshot_filesystem()`** | Files only (diff from base image, so efficient) | Indefinite | Weekly baselines |
| **`snapshot_directory()`** | Single directory tree | 30 days | Snapshotting `/workspace/node_modules` |
| **`_experimental_snapshot()`** | Full memory + filesystem | 7 days | Future: resume long analysis sessions |

---

## 6. Codex Hook API Surface Used

| Hook Event | Trigger | What We Use | Status |
|------------|---------|-------------|--------|
| `PreToolUse` | Before any Bash command | Intercept install commands | **Experimental** |
| `PostToolUse` | After any Bash command | Log install outcomes (optional) | **Experimental** |
| `matcher: "Bash"` | Filter to Bash tool only | Avoid intercepting non-shell tools | **Experimental** |
| Exit code 2 | Block command | Hard deny from hook | **Supported** |
| `permissionDecision: "deny"` | Block via JSON output | Structured deny | **Supported** |
| `systemMessage` | Warning to user | Warn without blocking | **Supported** |

### Codex Hook Limitations to Know

1. **Bash-only**: `PreToolUse` matcher currently only emits `Bash`. If Codex adds `apply_patch` or other tools that trigger installs, hooks won't fire.
2. **Bypass via script**: The model can write an install command to a `.sh` file and then `bash script.sh` — the hook sees `bash script.sh`, not `npm install`. Mitigate with exec policy rules that prompt for `bash *.sh`.
3. **No `PostToolUse` for exec_command path**: Per [GitHub issue #16246](https://github.com/openai/codex/issues/16246), `PostToolUse` doesn't fire for commands completed via the exec session polling path.
4. **Windows disabled**: Hooks are currently disabled on Windows.
5. **Concurrent hooks**: Multiple matching hooks run concurrently — one hook cannot prevent another from starting.

---

## 7. Operational Modes

### Mode 1: Per-Install Interception (Default)

Every `npm install` command is sandboxed before executing on host.

- **Latency**: 30-90 seconds added per install
- **Cost**: ~$0.01-0.05 per sandbox invocation (Modal pricing)
- **When to use**: Active development sessions, CI/CD pipelines

### Mode 2: Weekly Baseline Scan (Scheduled)

Cron job snapshots all project dependency trees weekly. Alerts on drift.

- **Latency**: N/A (async, background)
- **Cost**: ~$0.10-0.50 per project per week
- **When to use**: Production projects, compliance requirements
- **Implementation**: Modal scheduled function or external cron calling the baseline script

### Mode 3: PR-Triggered Analysis (CI Integration)

GitHub Action runs DepGuard on any PR that modifies `package.json` or lockfiles.

- **Latency**: 1-3 minutes added to CI
- **Cost**: ~$0.02-0.10 per PR
- **When to use**: Open source projects, team repos

---

## 8. Comparison to Devin's Architecture

| Dimension | Devin (Inferred) | DepGuard (This PRD) |
|-----------|-----------------|---------------------|
| **Isolation** | Full VM (KVM/QEMU) with own kernel | Modal container (shared kernel, gVisor/seccomp) |
| **Snapshot mechanism** | Host-FS reflink + `blockdiff` (4KiB block-level) | `snapshot_filesystem()` (file-level, diff from base image) |
| **Snapshot granularity** | Raw disk blocks (no file semantics) | Files and directories (full path + content awareness) |
| **Snapshot speed** | O(1) create via reflink, O(changed blocks) to diff | O(changed files) — optimized by Modal's image layer diffing |
| **Network monitoring** | Unknown (likely full VM network stack) | tcpdump inside container |
| **Sleep/wake** | First-class session lifecycle | Not replicated (sandbox is ephemeral per-analysis) |
| **Cost** | $20-500/month subscription | Pay-per-use (~$0.01-0.10 per analysis) |
| **Integration** | Proprietary API | Open, plugs into any Codex-compatible agent via hooks |

**Key advantage of file-level over block-level for supply chain analysis:** DepGuard's file-level snapshots give you `/Library/Caches/com.apple.act.mond` as a finding. Devin's `blockdiff` gives you "blocks 0x1A3F000-0x1A40000 changed" — you'd need additional tooling to map blocks back to files. For security analysis, semantic file paths are far more actionable.

---

## 9. Limitations & Honest Assessment

### When DepGuard Adds Real Value

1. **Packages with postinstall scripts that make network calls** — this is the axios pattern, and DepGuard catches it cold
2. **Packages that write files outside their own directory** — immediate red flag
3. **Background processes spawned during install** — the RAT pattern

### When DepGuard Is Overkill

1. **Well-known packages with no postinstall scripts** — most npm packages don't have postinstall hooks at all
2. **Projects using `--ignore-scripts`** — if you already disable postinstall, the primary attack vector is eliminated
3. **Lockfile-pinned projects that don't update deps** — no new code runs during `npm ci` with a pinned lockfile

### When DepGuard Is Insufficient

1. **Sophisticated attackers who detect sandbox environments** — check for container indicators and behave benignly
2. **Time-delayed payloads** — execute days after install, long after the sandbox is gone
3. **Compile-time attacks in native addons** — `.gyp` build steps can do anything during `node-gyp rebuild`

### The 30-90 Second Tax

The biggest adoption barrier. Every `npm install` adds 30-90 seconds. Options to mitigate:
- **Cache known-good results** by lockfile hash — if the exact same lockfile was analyzed before, skip
- **Allowlist popular packages** — don't sandbox `npm install express` if express is on a known-good list
- **Async mode** — run the sandbox analysis in parallel, let the install proceed, alert post-hoc if something is found (weaker security, better DX)

---

## 10. Future Extensions

### 10.1 Modal Memory Snapshots for Session Resume

When Modal's `_experimental_snapshot()` stabilizes (currently Alpha, 7-day TTL), DepGuard could snapshot the analysis sandbox mid-session and resume it later — enabling:
- Pausing an analysis to ask the developer a question
- Resuming a weekly baseline from where it left off after a timeout
- Branching analysis (test with vs. without a specific dependency)

### 10.2 LLM-Powered Script Analysis

Add a step that reads all `postinstall` scripts and feeds them to an LLM for code review:
- "Does this script contain obfuscated code?"
- "Does this script download external binaries?"
- "Does this script access credentials or environment variables?"

### 10.3 Provenance Verification

Check npm provenance attestations (Sigstore) for all dependencies:
- Was the package published via GitHub Actions OIDC (trusted) or CLI (untrusted)?
- Has the publishing email changed recently?
- Is the package version suspiciously new?

### 10.4 Integration with grith.ai (Layer 3)

For teams that want all three layers, DepGuard (Layer 2) feeds signals to grith's OS-level enforcement (Layer 3), creating a layered defense where:
- Layer 1 (static diff analysis) handles 95% of cases
- Layer 2 (DepGuard sandbox) handles ambiguous cases
- Layer 3 (grith syscall enforcement) prevents anything that slips through at runtime
