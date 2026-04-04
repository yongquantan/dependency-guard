# Adversarial Review — Dependency Guard

> Reviewed 2026-04-04 by three Codex (OpenAI) reviewers: Skeptic, Architect, Minimalist.
> Claude Opus served as lead judge. Verdict: **CONTESTED**.

## Intent

Build an educational walkthrough + practical Claude Code plugin for supply chain security, teaching harness engineering from first principles (intercept → reputation gate → filesystem forensics → LLM classification) while filling the genuine market gap of host-level filesystem diffing as a PostToolUse sensor.

## Verdict: CONTESTED

The project addresses a real, validated need and has a unique contribution (Layer 2 filesystem forensics). However, the README ships as a specification for code that doesn't exist yet, contains runtime bugs that would prevent execution, and makes protective claims that exceed what the architecture can deliver. The educational and strategic value is high; the current state of the artifact is not shippable.

---

## Findings

### HIGH Severity

#### 1. The repo is a README with no implementation files

The README uses present-tense shipping language ("you can actually use"), references `steps/`, `plugin/`, `tests/`, and install commands — but only `README.md` exists. A reader following the instructions will find nothing.

- **Lens:** Skeptic, Minimalist, Architect (unanimous)
- **Recommendation:** Either create the files or rewrite the README as a spec/RFC with future tense. Don't ship a ghost repo.

#### 2. The composed pipeline (Step 5) cannot run as written — two bugs

- `import_time()` returns `time.time` (the function) not `time.time()` (a float). `int(import_time())` throws `TypeError`.
- Imports `snapshot_diff`, `reputation_gate`, `llm_classify` but files are named `03-snapshot-diff.py`, `02-reputation-gate.py`, `04-llm-classify.py` — not valid Python module names.

- **Lens:** Skeptic, Architect (unanimous)
- **Recommendation:** Fix both bugs. Rename step files to importable names (e.g., `snapshot_diff.py`) or use `importlib`.

#### 3. `ecosystem` key mismatch breaks Layer 2 for Python installs

`parse_install_command()` emits `ecosystem="pypi"` but `EXPECTED_INSTALL_DIRS` only has a `"pip"` key. Python installs silently skip filesystem snapshotting entirely.

- **Lens:** Architect
- **Recommendation:** Align the key — use `"pypi"` consistently or `"pip"` consistently.

#### 4. ANTHROPIC_API_KEY and SOCKET_API_TOKEN exposed to the threat being defended against

A compromised postinstall runs between Pre and PostToolUse with full env access. It can exfiltrate the defender's API keys before any classification happens.

- **Lens:** Skeptic, Architect (unanimous)
- **Recommendation:** Document the vulnerability. Implement environment stripping (remove keys before install, restore for PostToolUse). Reference iron-proxy for production credential isolation.

#### 5. Install command parsing silently fails open

Misses `npm i --save-dev`, `uv add`, `pip install -r requirements.txt`, git URL installs. Parse failure falls through to `sys.exit(0)` — the guard silently disengages.

- **Lens:** Skeptic
- **Recommendation:** Fail closed (deny on parse failure with a warning), or explicitly document supported command forms and test against them.

#### 6. Layer 2 claims exceed capability

The README teaches readers it "catches what Layer 1 misses" but it only catches surviving filesystem artifacts. A package that reads `~/.aws/credentials`, exfiltrates over HTTPS, and cleans up leaves no diff. Network-only and in-memory attacks are invisible.

- **Lens:** Skeptic, Architect
- **Recommendation:** Add a Limitations section. Reframe Layer 2 as "catches filesystem-level compromise indicators" not "catches zero-days." **(DONE — Limitations section added to README.)**

### MEDIUM Severity

#### 7. Layer 3 re-classifies what Layer 2 already flagged, with less information

The LLM is only invoked when `suspicious_sensitive_changes` is non-empty — a condition Layer 2 already treats as critical. The prompt asks about "network calls" and "obfuscated code" but the input is only filenames and hashes, not code content.

- **Lens:** Minimalist, Skeptic
- **Recommendation:** Either feed actual file content to the LLM (making it genuinely useful), or make Layer 3 default-off and document it as an optional escalation for forensic investigation.

#### 8. Snapshot state management is fragile

`/tmp` is world-readable and is itself in `SENSITIVE_PATHS` (the tool flags its own writes). Session ID fallback to `"unknown"` causes cross-session collisions. Snapshot files are never cleaned up.

- **Lens:** Architect
- **Recommendation:** Use a user-owned directory (e.g., `~/.dep-guard/`), include PID in snapshot keys, add a cleanup routine, exclude the snapshot dir from sensitive path monitoring.

#### 9. Filesystem coverage misses obvious persistence paths

Doesn't monitor `.git/hooks/`, `.bashrc`, `.zshrc`, `.env`, lockfiles, or deep transitive dependencies (max_depth=3).

- **Lens:** Skeptic
- **Recommendation:** Add `.git/hooks/`, shell rc files, and `.env` to `SENSITIVE_PATHS`. Increase or remove depth limit for sensitive paths.

#### 10. The 5-step structure creates redundancy

Step 5 re-presents Steps 2-4 in composed form, forcing readers to re-read similar code. The teaching model also uses inconsistent framing (3 intervention points vs 4 layers vs 5 steps).

- **Lens:** Minimalist
- **Recommendation:** Keep the progressive build-up but cut Step 5's full listing — show only the composition logic and import the earlier steps.

### LOW Severity

#### 11. Cross-agent comparison is over-weighted and partially inaccurate

Codex has both cloud (sandboxed) and local (host access) modes — the table collapses them. The Devin section appears twice. The tool only works with Claude Code.

- **Lens:** Skeptic, Minimalist
- **Recommendation:** Shorten to one paragraph. Correct the Codex entry.

#### 12. `pkginfo.json` is dead state — written then deleted without being read

- **Lens:** Architect, Minimalist
- **Recommendation:** Remove it or use it to carry package identity from pre to post hook.

---

## What Went Well

- **The threat model is real and well-sourced.** The LiteLLM and Axios motivations are documented with CVEs, attributions, and citations. This isn't theoretical fear — it's grounded in incidents from the past two weeks.
- **The layered architecture is sound in principle.** The conditional escalation pattern (cheap computational checks first, expensive LLM only when needed) is the right design. Layer 2 filesystem forensics genuinely fills a gap that no other tool covers.
- **`urllib` over `requests`/SDK is the right minimalist choice.** Zero dependencies for the hook scripts is correct for a security tool.

---

## Lead Judgment

| # | Finding | Accept/Reject | Rationale |
|---|---------|---------------|-----------|
| 1 | No implementation files | **Accept** | Most obvious blocker. README must match reality or be reframed as spec. |
| 2 | Two runtime bugs | **Accept** | `import_time()` and import naming are unambiguous code errors. Must fix before shipping. |
| 3 | ecosystem key mismatch | **Accept** | Silent failure for all Python installs. Clear bug. |
| 4 | API key exposure | **Accept** | Real vulnerability. Env-stripping mitigation is low-cost and should be implemented + documented. |
| 5 | Parser fails open | **Accept** | A security tool that silently disengages on unrecognized input is worse than no tool. Fail closed or document scope. |
| 6 | Layer 2 overclaims | **Accept** | Limitations section added. |
| 7 | Layer 3 adds little signal | **Accept as medium** | Right that it re-classifies what Layer 2 caught. Keep as opt-in for educational value. Make default-off. |
| 8 | /tmp state fragility | **Accept** | Move to `~/.dep-guard/`. Simple fix. |
| 9 | Missing persistence paths | **Accept** | `.git/hooks/` and shell rc files are obvious additions. |
| 10 | 5-step redundancy | **Partially reject** | Progressive build-up IS the educational value. But Step 5 shouldn't repeat full listings. |
| 11 | Cross-agent comparison | **Accept as low** | Worth correcting but not a blocker. |
| 12 | Dead pkginfo.json | **Accept** | Remove it. |

---

## Viability Research Summary

**Score: 8/10.** Real market need (845k+ malicious packages tracked by Sonatype, 188% YoY growth), unique Layer 2 contribution, early competitive landscape. attach-guard (6 stars, Layer 1 only), Elastic supply-chain-monitor (333 stars, registry-level), Latio (7 stars, repo hardening) are complementary, not competitive. The filesystem forensics gap is genuine.

**iron-proxy assessment:** Well-built Go egress proxy with secret-injection-at-the-boundary — architecturally correct for credential isolation but requires containerization. For an educational project on bare host: strip env vars before installs, document the vulnerability, reference iron-proxy as the production approach for containerized CI/CD.
