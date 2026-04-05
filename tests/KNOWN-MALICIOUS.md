# Known Malicious Packages for Testing

These are real compromised packages from documented supply chain attacks. Use them to verify DepGuard detects threats at each layer.

**DO NOT install these on your host machine.** Steps 03-06 run them inside Modal sandboxes. Steps 01-02 only check metadata — they never execute the install.

---

## npm

### Axios (March 31, 2026) — UNC1069 / Sapphire Sleet (DPRK)

Hijacked maintainer account, published trojanized versions with a phantom dependency (`plain-crypto-js`) whose postinstall dropped a cross-platform RAT.

| Package | Version | Step 02 (reputation) | Steps 03-05 (sandbox) | Notes |
|---------|---------|----------------------|-----------------------|-------|
| `axios` | `1.14.1` | **DENY** (score 39, 2 critical) | ALLOW (version yanked — npm falls back to safe version) | Yanked from registry |
| `axios` | `0.30.4` | **DENY** (score ~39) | ALLOW (version yanked) | Yanked from registry |
| `plain-crypto-js` | `4.2.1` | DENY (if scored) | ALLOW (replaced with security placeholder) | npm took over the name |
| `axios` | `1.7.9` | **ALLOW** (score 70+) | **ALLOW** (0 signals) | Safe baseline |

**Attack details:** postinstall hook in `plain-crypto-js` downloaded and executed a RAT binary. Connected to `sfrclak.com:8000` at T+1.1s. Self-deleted after execution.

### Cline CLI (February 2026)

Compromised npm publish token injected OpenClaw into the AI coding assistant.

| Package | Version | Step 02 (reputation) | Install command |
|---------|---------|----------------------|-----------------|
| `cline` | `2.3.0` | DENY (if still on registry) | `npm install cline@2.3.0` |

---

## PyPI

### LiteLLM (March 24, 2026) — TeamPCP

Compromised maintainer credentials. Injected a `.pth` file that executed on every Python process startup, harvesting SSH keys, cloud tokens, Kubernetes secrets, and crypto wallets.

| Package | Version | Step 02 (reputation) | Steps 03-05 (sandbox) | Install command |
|---------|---------|----------------------|-----------------------|-----------------|
| `litellm` | `1.82.7` | DENY (if scored) | DENY (filesystem writes outside package) | `pip install litellm==1.82.7` |
| `litellm` | `1.82.8` | DENY (if scored) | DENY (filesystem writes outside package) | `pip install litellm==1.82.8` |
| `litellm` | `1.82.6` | ALLOW (pre-compromise) | ALLOW | `pip install litellm==1.82.6` |

**Attack details:** `.pth` file placed in `site-packages/` executed on every `python` invocation. Harvested `~/.ssh/`, `~/.aws/`, `~/.kube/`, and crypto wallet files. Exfiltrated over HTTPS.

---

## Test commands

### Step 02: Reputation gate (no sandbox needed)

```bash
# Should DENY — compromised version, score 39/100
echo '{"tool_input":{"command":"npm install axios@1.14.1"}}' | bash steps/02-reputation-gate/hook.sh

# Should DENY — compromised version
echo '{"tool_input":{"command":"npm install axios@0.30.4"}}' | bash steps/02-reputation-gate/hook.sh

# Should ALLOW — safe version, score 70+
echo '{"tool_input":{"command":"npm install axios@1.7.9"}}' | bash steps/02-reputation-gate/hook.sh
```

### Step 04: Sandbox analysis (requires Modal)

Note: axios@1.14.1 has been yanked from npm. The sandbox will install the latest safe version and report 0 signals. This is expected — see "Yanked Packages" below.

```bash
# Yanked version — sandbox sees clean install (npm falls back to safe version)
echo '{"hook_event_name":"PreToolUse","tool_input":{"command":"npm install axios@1.14.1"},"session_id":"test-yanked","cwd":"'$(pwd)'"}' \
  | bash steps/04-sandbox-analysis/hook.sh

# Safe version — should ALLOW with 0 signals
echo '{"hook_event_name":"PreToolUse","tool_input":{"command":"npm install axios@1.7.9"},"session_id":"test-safe","cwd":"'$(pwd)'"}' \
  | bash steps/04-sandbox-analysis/hook.sh
```

### Step 05: Full pipeline (requires Modal)

Step 05 composes ALL layers. For axios@1.14.1, the reputation check blocks it before the sandbox even starts — and suggests a safe version.

```bash
# Blocked by reputation gate (score 39, malware flag) — suggests safe version
echo '{"hook_event_name":"PreToolUse","tool_input":{"command":"npm install axios@1.14.1"},"session_id":"test-pipeline","cwd":"'$(pwd)'"}' \
  | bash steps/05-pipeline/hook.sh

# Passes reputation, passes sandbox — ALLOW
echo '{"hook_event_name":"PreToolUse","tool_input":{"command":"npm install axios@1.7.9"},"session_id":"test-pipeline-safe","cwd":"'$(pwd)'"}' \
  | bash steps/05-pipeline/hook.sh
```

---

## Important: Yanked Packages and the Sandbox Gap

As of April 2026, **axios@1.14.1 and @0.30.4 have been yanked from npm.** The registry returns `E404 - No match found`. Similarly, `plain-crypto-js` has been replaced with a security placeholder package (`0.0.1-security.0`, zero deps, "security holding package").

This means:
- **The sandbox (steps 03-04) cannot catch these packages.** When you run `npm install axios@1.14.1` in the sandbox, npm silently falls back to the latest safe version. The sandbox sees a clean install, reports 0 signals, and allows it.
- **Reputation (step 02) still catches them.** Socket.dev remembers the compromise — `axios@1.14.1` scores 39/100, flagged as malware with 2 critical issues. It also suggests the latest safe version.

This demonstrates why the layers are complementary:

| Time window | What catches it | Which step |
|-------------|----------------|------------|
| **Package is live and malicious** (0-3 hours for axios) | Sandbox detects behavioral signals (network, filesystem, processes) | Steps 03-04 (sandbox only, no reputation) |
| **Package is yanked but score persists** (3 hours onward) | Reputation check via Socket.dev historical data | Step 02 (reputation only, no sandbox) |
| **Package is unknown to Socket.dev** (zero-day, new typosquat) | Sandbox is the only defense | Steps 03-04 |
| **All layers composed** | Reputation short-circuits known-bad + suggests safe version; sandbox catches the rest | Step 05 (pipeline) |

The sandbox's value is catching threats **during the window before anyone flags them** — the hours between a compromised version being published and it being reported/yanked. Reputation databases have a lag; the sandbox doesn't.

## Other Notes

- Each step teaches one layer independently. Only step 05 combines reputation + sandbox.
- Socket.dev scores may change over time as more data is collected. The scores listed here are from April 2026.
- For PyPI packages, Socket.dev coverage may be less comprehensive than npm. The sandbox becomes more important for Python packages.
- To test sandbox detection of truly malicious behavior, you'd need a package that is still live on the registry with a malicious postinstall. See `tests/fixtures/axios-attack-signals.json` for simulated signals from the axios attack pattern.
