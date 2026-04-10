# Contributing to DepGuard

Thanks for contributing to DepGuard.

This project is both:

- a working dependency-security prototype for AI coding agents
- an educational walkthrough that teaches how the system is built layer by layer

That means good contributions improve one or both of these:

- the real runtime used by the plugin
- the clarity of the teaching and demo experience

## What This Repo Is

DepGuard intercepts dependency install commands from AI coding agents, checks package reputation, runs installs in a Modal sandbox, analyzes behavior, and decides whether the real host install should proceed.

There are three main surfaces in the repo:

```text
DepGuard/
├── steps/         educational build-up from primitive hook to full pipeline
├── plugin/        packaged Claude Code plugin and shared runtime
├── bin/           shared launcher for Codex/local hook usage
├── tests/         parser, policy, and fixture-based tests
├── demo-video/    marketing/demo artifact
└── README.md      product story and architecture overview
```

## Where To Start

If you are new to the codebase, read in this order:

1. `README.md`
2. `steps/01-bare-hook/`
3. `steps/02-reputation-gate/`
4. `steps/04-sandbox-analysis/`
5. `steps/05-pipeline/`
6. `plugin/runtime/`

The mental model is:

```text
hook -> command filter -> pipeline
     -> reputation check
     -> sandbox run
     -> signal collection
     -> decision engine
     -> hook response + audit log
```

## Source Of Truth

This repo currently has some intentional duplication:

- `steps/05-pipeline/` is the final educational composition
- `plugin/runtime/` is the packaged runtime used by the plugin

When changing behavior, treat `plugin/runtime/` as the production-facing runtime.

If your change also affects the tutorial flow, update the relevant `steps/` version too. If you only update one copy, call that out explicitly in your PR so reviewers can decide whether the divergence is intentional.

## High-Value Contribution Areas

- Better package command parsing across npm, pnpm, bun, pip, and uv
- Better sandbox signal quality with fewer false positives
- Improved degraded-mode behavior when Socket or Modal is unavailable
- More realistic attack fixtures and evaluation cases
- Better audit logs and forensic summaries
- Better cross-agent support, especially Codex and Cursor-style hooks
- Improvements to onboarding, docs, diagrams, and demo reproducibility

## Contribution Principles

Please optimize for these qualities:

- Keep the core runtime small and readable
- Prefer explicit, inspectable logic over “magic”
- Make security tradeoffs obvious in code and docs
- Preserve the repo’s teaching value, not just runtime behavior
- Fail clearly when protection is degraded; do not imply safety that was not actually verified

## Development Setup

Requirements:

- Python 3.9+
- [uv](https://docs.astral.sh/uv/) (Python package manager)
- `jq`
- [Socket CLI](https://www.npmjs.com/package/@socketsecurity/cli) and account if working on reputation checks
- [Modal CLI](https://modal.com/docs/guide/modal-user-account-setup) and account if working on sandbox flows

Basic setup:

```bash
uv sync --extra dev
```

Authenticate with the external services via their CLIs:

```bash
# Modal (sandbox features — opens browser, stores credentials in ~/.modal.toml)
modal setup

# Socket.dev (reputation checks — prompts for API key)
socket login
export SOCKET_API_TOKEN="sktsec_your_token_here"  # add to ~/.zshrc for persistence
```

## Running Tests

Run the test suite:

```bash
uv run pytest -v
```

Lint and type check:

```bash
uv run ruff check .
uv run ty check
```

You can also manually exercise the step-based hooks from the README examples.

## Code Organization

Key runtime files:

- `plugin/runtime/hook.sh`: shell entrypoint used by the packaged hook
- `plugin/runtime/pipeline.py`: orchestration layer
- `plugin/runtime/reputation_gate.py`: command parsing and Socket.dev checks
- `plugin/runtime/sandbox_runtime.py`: Modal sandbox execution
- `plugin/runtime/signal_collection.py`: behavioral signal extraction
- `plugin/runtime/decision_engine.py`: allow/warn/deny policy
- `plugin/runtime/progress.py`: stderr progress UX

Plugin packaging:

- `plugin/.claude-plugin/plugin.json`
- `plugin/hooks/hooks.json`
- `plugin/bin/setup.sh`
- `plugin/bin/dep-guard`

Cross-agent/local launcher:

- `bin/dep-guard`

## Testing Expectations

At minimum, behavior changes should include one of:

- unit tests for parser or decision logic
- fixture updates for attack or benign cases
- documented manual verification steps in the PR

If you change any of these, tests are especially important:

- package parsing
- sandbox signal heuristics
- decision thresholds
- fallback behavior when Modal or Socket is unavailable

## PR Guidance

A strong PR description should include:

- what changed
- why it changed
- whether the change affects `plugin/runtime/`, `steps/`, or both
- how it was verified
- any known tradeoffs or remaining gaps

For security-sensitive changes, include:

- what attack or failure mode this improves
- whether it changes false-positive or false-negative risk
- whether the system now fails more open or more closed

## Common Pitfalls

- Updating `steps/05-pipeline/` but forgetting `plugin/runtime/`
- Updating `plugin/runtime/` without deciding whether the teaching path should match
- Making detection logic more complex without making it more explainable
- Adding “security” messaging that overstates what the sandbox really verified
- Treating the demo video as proof of runtime behavior without a reproducible test path

## Good First Contributions

- Tighten README setup instructions
- Add missing tests around command parsing edge cases
- Improve audit log fields
- Add more controlled malicious fixtures
- Improve contributor-facing architecture diagrams
- Reduce duplication between `steps/05-pipeline/` and `plugin/runtime/`

## If You’re Unsure

Open an issue or PR with a small proposal first.

The best contributions here usually make the project easier to:

- trust
- demo
- extend
- teach
