# Deployment Guide: From Educational Prototype to Production

This repo teaches supply chain security for AI coding agents through progressive steps. This document covers how you'd deploy DepGuard in a real team or CI/CD environment — the caching, sharing, and async strategies that make the 30-90 second sandbox tax tolerable.

---

## The Performance Problem

Every `npm install` / `pip install` triggers a Modal sandbox. That's 30-90 seconds of blocking time. For a developer installing 5 packages in a session, that's 2.5-7.5 minutes of waiting.

Three strategies address this:

1. **Lockfile hash caching** — skip the sandbox if the exact lockfile was already analyzed
2. **Reputation-based fast path** — only sandbox unknown/low-reputation packages
3. **Async sandbox with CI/CD gating** — don't block the developer, block the merge

They're complementary. Here's how each works.

---

## Strategy 1: Lockfile Hash Caching

### Concept

The dependency tree is deterministic given a lockfile. If `sha256(package-lock.json)` + the install command were already analyzed and passed, there's no reason to sandbox again.

### Cache key

```
sha256({lockfile_contents}:{install_command})
```

For example, `npm install axios` with a specific `package-lock.json` always produces the same dependency tree. Cache the sandbox verdict keyed on this hash.

### Two-tier cache

| Tier | Storage | Lookup speed | Scope |
|------|---------|-------------|-------|
| **L1** | Local file (`~/.dep-guard/cache/`) | <1ms | This machine only |
| **L2** | Modal Volume (`depguard-cache`) | ~100-300ms | Shared across team + CI |

### Flow

```
PreToolUse fires
  → hash lockfile + command
  → check L1 (local cache)
    → HIT → allow immediately (0ms added)
    → MISS → check L2 (Modal Volume)
      → HIT → allow, populate L1 (100-300ms added)
      → MISS → run full sandbox (30-90s), write to L1 + L2
```

### Impact

- Second install of the same lockfile on the same machine: **0ms**
- Second install of the same lockfile on a different team member's machine: **~200ms**
- `npm ci` in CI/CD with a pinned lockfile: **0ms** after first run
- Genuinely new dependency added: **30-90s** (this is the case that matters)

### Modal Volume setup

```python
import modal

cache_vol = modal.Volume.from_name("depguard-cache", create_if_missing=True)

# Write after successful sandbox analysis
with cache_vol.batch_upload() as batch:
    batch.put_file(local_cache_path, f"results/{cache_key}.json")

# Read before spawning sandbox
try:
    for entry in cache_vol.listdir(f"results/{cache_key}.json"):
        cached = cache_vol.read_file(f"results/{cache_key}.json")
        return json.loads(cached)
except FileNotFoundError:
    pass  # Cache miss — run sandbox
```

### Cache invalidation

- **Key includes lockfile hash** — any dependency change invalidates the cache naturally
- **TTL of 7 days** — even if the lockfile hasn't changed, re-analyze weekly in case a previously-clean package was compromised after install
- **Manual flush** — `rm -rf ~/.dep-guard/cache/` for local, or delete the Modal Volume

---

## Strategy 2: Reputation-Based Fast Path

### Concept

Not every package needs sandboxing. `express` (30M weekly downloads, Socket score 95) is different from `plain-crypto-js` (0 downloads, no score). Use the Layer 1 reputation check to decide whether Layer 2 sandboxing should be synchronous (blocking) or async (non-blocking).

### Decision matrix

| Reputation | Cache status | Action | Latency added |
|-----------|-------------|--------|---------------|
| High score (>80), no alerts | Cache hit | Allow | 0ms |
| High score (>80), no alerts | Cache miss | Allow + async sandbox | <500ms |
| Medium score (60-80) | Cache hit | Allow | 0ms |
| Medium score (60-80) | Cache miss | Block, sync sandbox | 30-90s |
| Low score (<60) or alerts | Any | Block, sync sandbox | 30-90s |
| Unknown (no Socket data) | Any | Block, sync sandbox | 30-90s |

### Why this works

The packages most likely to be compromised are the ones with low reputation scores — typosquats, newly published packages, packages with maintainer changes. These are exactly the ones worth waiting 60 seconds to sandbox. Well-known packages with strong reputations get a fast path.

### The async sandbox for high-rep packages

Even when you allow a high-rep package without blocking, you should still sandbox it asynchronously and cache the result. This way:

- The developer isn't blocked
- The cache gets populated for next time
- If the sandbox finds something unexpected, the PostToolUse hook (or a background notification) can alert

```
PreToolUse:
  → reputation check: score 92, no alerts
  → cache miss
  → allow immediately (don't block)
  → fire sandbox in background (Modal Sandbox.create, don't wait)

PostToolUse (or background check):
  → sandbox finished?
  → signals found? → inject additionalContext warning
  → no signals? → write to cache
```

### Risk acknowledgment

This introduces a window where a compromised high-reputation package (like axios) could execute before the sandbox catches it. This is a tradeoff: the axios attack was on a package with >100M weekly downloads and a high reputation score. A pure reputation-based fast path would have let it through.

Mitigation: combine with `--ignore-scripts` for the initial install, then re-run with scripts enabled inside the sandbox. This is more complex to implement but eliminates the window.

---

## Strategy 3: CI/CD Pipeline (Async, PR-Gated)

### Concept

Instead of (or in addition to) blocking the developer at install time, run DepGuard as a CI check on pull requests that modify lockfiles. This doesn't protect during development, but prevents compromised dependencies from reaching main.

### GitHub Action

```yaml
# .github/workflows/depguard.yml
name: DepGuard Supply Chain Check

on:
  pull_request:
    paths:
      - '**/package-lock.json'
      - '**/yarn.lock'
      - '**/pnpm-lock.yaml'
      - '**/uv.lock'
      - '**/requirements.txt'
      - '**/Pipfile.lock'

jobs:
  depguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.12'

      - name: Install DepGuard
        run: |
          pip install modal anthropic
          # modal setup should use MODAL_TOKEN_ID and MODAL_TOKEN_SECRET
          # from GitHub Secrets

      - name: Run sandbox analysis
        env:
          MODAL_TOKEN_ID: ${{ secrets.MODAL_TOKEN_ID }}
          MODAL_TOKEN_SECRET: ${{ secrets.MODAL_TOKEN_SECRET }}
          SOCKET_API_TOKEN: ${{ secrets.SOCKET_API_TOKEN }}
        run: |
          # Detect which ecosystem changed
          if git diff --name-only origin/main | grep -q 'package-lock.json\|yarn.lock\|pnpm-lock.yaml'; then
            python3 steps/04-sandbox-analysis/snapshot_diff.py \
              --command "npm ci" \
              --cwd . \
              --ecosystem npm
          fi

          if git diff --name-only origin/main | grep -q 'requirements.txt\|uv.lock\|Pipfile.lock'; then
            python3 steps/04-sandbox-analysis/snapshot_diff.py \
              --command "pip install -r requirements.txt" \
              --cwd . \
              --ecosystem pypi
          fi

      - name: Post results
        if: failure()
        uses: actions/github-script@v7
        with:
          script: |
            github.rest.issues.createComment({
              owner: context.repo.owner,
              repo: context.repo.repo,
              issue_number: context.issue.number,
              body: '🚨 **DepGuard**: Supply chain signals detected in lockfile changes. Check the action log for details.'
            })
```

### CI populates the shared cache

When CI runs the sandbox, it writes results to the Modal Volume. This means local developers benefit from CI's analysis:

```
Developer A adds axios to package.json
  → pushes PR
  → CI runs DepGuard sandbox on the new lockfile
  → sandbox passes, result cached in Modal Volume
  → PR merges

Developer B pulls main, runs npm install
  → PreToolUse hook fires
  → lockfile hash matches the CI-cached result in Modal Volume
  → cache HIT → allow immediately (200ms)
```

### When to use CI vs local hooks

| Scenario | Local hook | CI pipeline | Both |
|----------|-----------|-------------|------|
| Solo developer, security-conscious | Yes | Optional | Ideal |
| Team repo, mixed security awareness | Optional | Yes | Ideal |
| Open source, accepting external PRs | No (contributors won't have Modal) | Yes | CI only |
| Compliance requirement | Yes | Yes | Required |

---

## Where the Hook Config Lives

### Repo-level (recommended for teams)

Commit the hook config so every team member gets DepGuard when they clone:

```
your-repo/
├── .claude/
│   └── settings.json      # Claude Code hook config
├── .codex/
│   └── hooks.json          # Codex CLI hook config
└── ...
```

Claude Code and Codex CLI both support repo-level hook config. When a developer clones the repo and runs their agent, the hooks activate automatically. No per-machine setup beyond `modal setup`.

### User-level (recommended for individual developers)

If you want DepGuard on every project:

- Claude Code: `~/.claude/settings.json`
- Codex CLI: `~/.codex/hooks.json`

User-level hooks apply to all repos. Repo-level hooks stack on top.

### CI/CD (no hooks needed)

GitHub Actions don't use hooks. They call the sandbox analysis script directly. The hook config is irrelevant in CI — you're running the analysis as a build step, not intercepting an agent.

---

## Putting It All Together

### Recommended production setup

```
┌─────────────────────────────────────────────────────────┐
│  Developer machine                                       │
│                                                          │
│  .claude/settings.json or .codex/hooks.json              │
│  (committed to repo)                                     │
│                                                          │
│  PreToolUse hook:                                        │
│    1. Reputation check (Socket.dev, <500ms)              │
│    2. Cache check (local L1 + Modal Volume L2)           │
│    3. HIT → allow (0-200ms)                              │
│    4. MISS + high rep → allow + async sandbox            │
│    5. MISS + low rep → block, sync sandbox (30-90s)      │
│                                                          │
│  Local cache: ~/.dep-guard/cache/                        │
└──────────────────────┬──────────────────────────────────┘
                       │ writes to / reads from
                       ▼
┌─────────────────────────────────────────────────────────┐
│  Modal Volume: depguard-cache                            │
│  (shared across team + CI)                               │
│                                                          │
│  Cache entries keyed by sha256(lockfile:command)          │
│  TTL: 7 days                                             │
└──────────────────────┬──────────────────────────────────┘
                       │ populated by
                       ▼
┌─────────────────────────────────────────────────────────┐
│  CI/CD (GitHub Actions)                                  │
│                                                          │
│  Triggers on: lockfile changes in PRs                    │
│  Runs: full sandbox analysis                             │
│  Writes: results to Modal Volume cache                   │
│  Posts: PR comment if signals found                      │
│  Blocks: merge if critical signals                       │
└─────────────────────────────────────────────────────────┘
```

### Cost at scale

| Usage | Modal cost | Socket.dev cost |
|-------|-----------|-----------------|
| Solo dev, 10 installs/day, 50% cache hit | ~$0.05-0.25/day | Free tier |
| Team of 5, 50 installs/day, 80% cache hit | ~$0.10-0.50/day | Free tier |
| CI, 20 PRs/day with lockfile changes | ~$0.20-1.00/day | Free tier |

Modal's pay-per-use pricing means you only pay for actual sandbox invocations. With caching, the majority of installs are free after the first analysis.
