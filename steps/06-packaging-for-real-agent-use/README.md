# Step 6: Packaging for real agent use

Step 5 is the final security engine.

Step 6 is the distribution layer that makes DepGuard usable in real agent workflows:

- Claude Code plugin packaging
- Codex hook configuration
- A stable launcher script in `plugin/bin/dep-guard`
- Environment defaults in `plugin/settings.json`

This step does not add new detection logic. It wraps the Step 5 pipeline so you can
install and run it consistently in Claude Code and Codex.

## What lives where

- `steps/05-pipeline/` contains the actual decision engine
- `plugin/` contains the packaging surface used by Claude Code
- This folder contains hook configs that point at the packaged launcher

## Files in this step

- `hook.sh` — delegates to `plugin/bin/dep-guard`
- `claude-hooks.json` — repo-local Claude Code hook config for real use
- `codex-hooks.json` — repo-local Codex hook config for real use

## Smoke test

From the repository root:

```bash
echo '{"tool_input":{"command":"npm install axios"},"session_id":"test-step6","cwd":"'$(pwd)'"}' \
  | bash steps/06-packaging-for-real-agent-use/hook.sh
```

## Recommended usage

- Claude Code: load the plugin from `plugin/`, or use `claude-hooks.json`
- Codex: copy `codex-hooks.json` into `.codex/hooks.json`

If you are learning the internals, read Step 5 first.
