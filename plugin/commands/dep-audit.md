# /dependency-guard:dep-audit

Run a supply chain security audit on the current project.

## Steps

1. Check if lockfiles exist and are committed (`package-lock.json`, `yarn.lock`, `uv.lock`, `poetry.lock`)
2. Run `npm audit` or `pip audit` if available
3. Check for unpinned dependency ranges in `package.json` or `pyproject.toml`
4. Review `~/.dep-guard/snapshots/` for recent forensic logs
5. Report findings with severity levels and remediation steps
