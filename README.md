<h1 align="center">
  <img alt="acg — Agent Config Gate" src="docs/assets/acg-banner-dark.png" width="100%" />
</h1>

<p align="center">
  <strong>Fail-closed, zero-dependency pre-merge CI gate for AI agent configurations.</strong><br />
  Offline, read-only, zero-telemetry Rust binary for Google Antigravity, Claude Code, and OpenCode: <code>1</code> package in <code>Cargo.lock</code>, <code>#![forbid(unsafe_code)]</code>.
</p>

<p align="center">
  <a href="Cargo.toml"><img alt="Rust 1.75+ MSRV" src="docs/assets/acg-pill-rust.svg" /></a>
  <a href="Cargo.lock"><img alt="0 external crates" src="docs/assets/acg-pill-crates.svg" /></a>
  <a href="#security-model--trust-boundaries"><img alt="Offline and read-only" src="docs/assets/acg-pill-mode.svg" /></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="docs/assets/acg-pill-license.svg" /></a>
  <a href="https://crates.io/crates/agent-config-gate"><img alt="crates.io: v1.0.1" src="docs/assets/acg-pill-cratesio.svg" /></a>
  <a href="https://github.com/kairahann/homebrew-tap"><img alt="Homebrew: kairahann/tap" src="docs/assets/acg-pill-homebrew.svg" /></a>
  <a href="https://x.com/AgentConfigGate"><img alt="X: @AgentConfigGate" src="docs/assets/acg-pill-x.svg" /></a>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> ·
  <a href="#what-blocks-a-merge">Merge Decisions</a> ·
  <a href="#multi-runtime-ci">Multi-runtime CI</a> ·
  <a href="#supported-runtimes">Runtimes</a> ·
  <a href="#installation">Install</a> ·
  <a href="#github-actions-sarif--policy-gate">GitHub Actions</a> ·
  <a href="#rule-matrix-r01r14">Rules</a> ·
  <a href="#security-model--trust-boundaries">Security</a>
</p>

---

**Why `acg` as a CI security gate:**

- **Minimal supply chain:** `0` external Cargo crates (`1` package in `Cargo.lock` vs. `451` in `agent-sh/agnix v0.66.2`, verified 2026-12-19), `#![forbid(unsafe_code)]`, offline, read-only, zero telemetry.
- **Tamper-resistant floor:** `R09*` security rules cannot be disabled or downgraded by in-tree config or inline suppressions, and `16` fail-closed security-relevant skips block `check` regardless of `--skip-policy`.
- **Verified CI delivery:** Sigstore-backed (`gh attestation verify`) + `SHA256SUMS` Composite Action with fork-safe detached-worktree PR startup-prefix Budget Diffs.

Two examples from the [synthetic fixtures](#what-acg-catches) show what blocks a merge (`R12a` enforces Antigravity's `24,000 B` cap, which `agnix v0.66.2` also checks via `AGY-RL-003`):

| Profile / Example | Finding or Skip | Measured | Default `check` result |
|---|---|---:|---|
| Antigravity (`R12a` expanded rule, 75 B on disk) | `R12a` | 25,514 B (limit 24,000 B) | Error: fails `check` (exit `1`) |
| Antigravity (`R01` modeled startup prefix) | `R01` | 25,883 B (limit 7,500 B) | Warning: passes `check` alone (exit `0`) |
| Claude Code + shared security (`0` findings) | `duplicate_json_key` (`.mcp.json`), `invalid_utf8` (`.agents/rules/badutf8.md`) | `2` `[SECURITY]` skips | Fail-closed: fails `check` (exit `1`) |

Use `scan` to inspect a report (exits `0` on completion, even with errors). Use `check` to enforce policy (exits `1` on blocking findings or security-relevant skips; `2` on config errors or all-skipped inputs without `--allow-empty`). See [What blocks a merge?](#what-blocks-a-merge). `acg` never runs hooks, scripts, or MCP servers; keep using your source-code and secret scanners.

> **v1.0.1 scope:** This release checks Google Antigravity, Claude Code, and OpenCode configurations offline. Cursor, GitHub Copilot, and Codex CLI configurations are outside the three modeled profiles. See [scan scope](#what-acg-is-not).

---

## Quick Start

For prebuilt installs via Cargo (`cargo install agent-config-gate --locked`), Homebrew (`brew install kairahann/tap/acg`), or verified release binaries, see [Installation](#installation).

### Build from source

Requires Rust `1.75+`. The build is offline and uses zero external crates.

```bash
cargo build --offline --locked --release
./target/release/acg --version
./target/release/acg scan --project . --scope project --no-path-probe
```

On the `agent-config-gate` source checkout, that `scan` prints an all-zero report with `Completeness: complete` and `0` findings: the repository keeps its agent examples under `examples/`, which the nested source walk excludes. JSON, SARIF, and Markdown also record runtime-model entries in `unmeasuredSources` (Markdown under Unmeasured Sources); `pretty` displays `unsupported_runtime_detected:*` and `unevaluated_profile:*` notices and omits the rest. Continue with the demo to see findings.

To build from a fresh clone, run `git clone https://github.com/kairahann/agent-config-gate.git` and `cd agent-config-gate` first.

### Try the demo

The [before and after demo](examples/demo/README.md) changes one Antigravity trigger from `alwaysOn` to `always_on`. Run these separately from the repository root (`check` exits `1` on `before` with `R08a`, then `0` on `after`):

```bash
./target/release/acg check --project examples/demo/before --scope project --runtime antigravity --no-path-probe
./target/release/acg check --project examples/demo/after --scope project --runtime antigravity --no-path-probe
```

The [expanded rule demo](examples/demo/README.md#expanded-rule-size) changes one line ending in an included file: `R01` stays constant while `R12a` flips the exit code. In the examples below, `acg` stands for `./target/release/acg` (Windows: `.\target\release\acg.exe`).

---

## What blocks a merge?

If CI requires `acg check` to pass, both `1` and `2` block the merge. Each row assumes default flags (`--fail-on error`, `--skip-policy warn`) and only the condition shown.

<p align="center">
  <img alt="acg architecture flow: Antigravity, Claude Code, and OpenCode configs pass through the offline read-only acg v1.0.1 policy gate yielding Exit 0 Pass, Exit 1 Block with SARIF, or Exit 2 Block on config/empty errors" src="docs/assets/acg-flow-dark.png" width="100%" />
</p>

| Condition | Exit | Decision |
|---|---:|---|
| No policy violations or skips | `0` | Pass |
| Startup budget warning only (`R01`) | `0` | Pass |
| Invalid Antigravity trigger (`R08a`) | `1` | Block |
| Expanded Antigravity rule exceeds its limit (`R12a`) | `1` | Block |
| Security-relevant skip in a completed evaluation | `1` | Block |
| All discovered inputs skipped (`all_inputs_skipped`) | `2` | Block |
| Invalid policy configuration | `2` | Block |

`--fail-on warn` blocks on warning and error **findings**; it does not change how skips affect the exit code. With only non-security skips and no findings, both `--fail-on` thresholds behave identically:

| Skip policy | Exit | Decision |
|---|---|---|
| `--skip-policy ignore` | `0` | Pass |
| `--skip-policy warn` | `0` | Pass (default) |
| `--skip-policy fail` | `1` | Block |

`--allow-empty` lets evaluation continue when every input was skipped. Neither it nor `--skip-policy` waives security-relevant skips. Both the composite action and manual workflow under [GitHub Actions](#github-actions-sarif--policy-gate) upload SARIF reports only for exits `0` and `1`.

---

## Multi-runtime CI

`--runtime auto` selects exactly one profile for the project using fixed precedence (`claude` > `opencode` > `antigravity`, defaulting to `antigravity`); it does not run all profiles. When markers for other modeled profiles exist, `auto` marks the report `incomplete`, records each detected-but-unevaluated profile as `unevaluated_profile:<runtime>` in `unmeasuredSources`, and prints a `pretty` notice naming those profiles (without changing `check`'s exit code on its own). Repositories using multiple runtimes should run one explicit `check` per profile and preserve any nonzero exit code:

```bash
status=0
for runtime in antigravity claude opencode; do
  acg check --project . --scope project --runtime "${runtime}" \
    --fail-on error --scan-examples --no-path-probe \
    --format sarif > "acg-${runtime}.sarif" || status=$?
done
exit "${status}"
```

With `set -e`, `|| status=$?` keeps the loop running while preserving a failing status. For untrusted pull requests, pass `--config` from the protected base branch (see [docs/config.md](docs/config.md)).

`R12b` (Claude skill listing truncation) is a warning by default, so `--fail-on error` does not block it. To make only that check blocking, put `{"configVersion":"1.0","rules":{"severityOverrides":{"R12b":"error"}}}` in your trusted base-branch config and pass it with `--config`:

```bash
acg check --project . --scope project --runtime claude --config /path/to/base-branch/acg.config.json --fail-on error --no-path-probe
```

---

## What `acg` Catches

Reproduce this synthetic `acg v1.0.1` run (`exit 1`) from the repository root against `tests/corpus/dev/rt_antigravity_triggers_24kb_hooks_manifests/project`:

<p align="center">
  <img alt="acg check terminal demo catching 5 errors, 2 warnings, 1 info, and 1 skip on the synthetic Antigravity fixture" src="docs/assets/acg-what-it-catches.gif" width="100%" />
</p>

<details>
<summary><strong>Expand terminal output (interactive TTY boxed layout)</strong></summary>

Interactive TrueColor terminals render the centered `>|<` Smoke × Flame ANSI logo beneath `EXIT 1`; piped, CI, legacy Windows console, and `--color never` runs emit plain single-line ASCII.

```text
$ acg check --project tests/corpus/dev/rt_antigravity_triggers_24kb_hooks_manifests/project --scope project --no-path-probe
╭────────────────────────────────────────────────────────────────────────────────╮
│ >|< ACG v1.0.1  ·  antigravity / antigravity-2026.12       OFFLINE · READ-ONLY │
├────────────────────────────────────────────────────────────────────────────────┤
│ Completeness: incomplete  |  Prefix: 25,883 B (~6,470 tok/turn, 3.23% window)  │
│ Budget bar:   ███████▏█████████████████  25,883 B / 7,500 B limit              │
│ Rules: 210 B · Imports: 25,527 B · Skills: 146 B · Save: 18,383 B              │
│ Findings:     5 error · 2 warn · 1 info  |  Suppressed: 0  |  Skips: 1         │
╰────────────────────────────────────────────────────────────────────────────────╯

╭─ [warn] R01  <aggregate> ──────────────────────────────────────────────────────╮
│ Modeled startup prefix (25883 B) exceeds policy-default budget (7500 B) (lower │
│ bound: MCP or skipped sources exist).                                          │
│ Fix: Move verbose guidelines out of always-on rules into on-demand skills or   │
│ references/.                                                                   │
╰────────────────────────────────────────────────────────────────────────────────╯
┃╭─ [error] R08a  .agents/rules/bad-trigger.md:1:1 ──────────────────────────────╮
┃│ Invalid Antigravity trigger 'alwaysOn'; expected one of always_on,            │
┃│ model_decision, glob, manual.                                                 │
┃│ Fix: Add a valid frontmatter 'trigger' (always_on, model_decision, glob, or   │
┃│ manual).                                                                      │
┃╰───────────────────────────────────────────────────────────────────────────────╯
╭─ [error] R08b  .agents/skills/nodesc/SKILL.md:1:1 ─────────────────────────────╮
│ Antigravity SKILL.md frontmatter is missing required 'description' field.      │
│ Fix: Add a concise 'description' explaining what the skill does and when to    │
│ activate it.                                                                   │
╰────────────────────────────────────────────────────────────────────────────────╯
╭─ [info] R08b  .agents/skills/noname/SKILL.md:1:1 ──────────────────────────────╮
│ Antigravity SKILL.md omits 'name' (public docs default to folder name;         │
│ installed docs mark it required).                                              │
│ Fix: Add an explicit 'name' field to avoid ambiguity across Antigravity        │
│ versions.                                                                      │
╰────────────────────────────────────────────────────────────────────────────────╯
╭─ [error] R10  .agents/rules/cycle-a.md:4:2 ────────────────────────────────────╮
│ Local include error: Cyclic include detected across canonical file stack.      │
│ Fix: Fix the include path, break the cycle, or keep includes within project    │
│ caps.                                                                          │
╰────────────────────────────────────────────────────────────────────────────────╯
╭─ [error] R10  .agents/rules/cycle-b.md:4:2 ────────────────────────────────────╮
│ Local include error: Cyclic include detected across canonical file stack.      │
│ Fix: Fix the include path, break the cycle, or keep includes within project    │
│ caps.                                                                          │
╰────────────────────────────────────────────────────────────────────────────────╯
┃╭─ [error] R12a  .agents/rules/huge-inc.md:1:1 ─────────────────────────────────╮
┃│ Antigravity rule is 25514 raw bytes after includes, exceeding the 24,000 B    │
┃│ runtime per-file cap (silently truncated by 1514 B).                          │
┃│ Fix: Split the rule or trim expanded @[label](path) includes below 24,000 raw │
┃│ bytes.                                                                        │
┃╰───────────────────────────────────────────────────────────────────────────────╯
╭─ [warn] R13b  .agents/hooks.json:1:69 ─────────────────────────────────────────╮
│ Configured local hook script './scripts/missing-hook.sh' does not exist.       │
│ Fix: Create the missing hook script or update the hook command path.           │
╰────────────────────────────────────────────────────────────────────────────────╯

╭─ [info] SKIP  unsupported_manifest_inherits (.agents/skills.json) ─────────────╮
│ Manifest uses 'inherits' external paths; skipped in offline static scan.       │
╰────────────────────────────────────────────────────────────────────────────────╯

╭────────────────────────────────────────────────────────────────────────────────╮
│  EXIT 1   MERGE BLOCKED · 5 error, 2 warn, 1 info, 1 skip     0 files modified │
╰────────────────────────────────────────────────────────────────────────────────╯
```

</details>

`2026.12` is the documentation snapshot date, not a vendor release. `tok/turn` in boxed TTY output (`proxy tok/turn` in plain ASCII) uses `bytes / 4`. `Save` in boxed TTY output (`EstSave` in plain ASCII) estimates removable startup-prefix bytes (`25,883 - 7,500 = 18,383 B` here), and `lower bound: MCP or skipped sources exist` marks the prefix as a floor. Exit `1` comes from the error findings; the `[info]` skip is non-security.

For Claude `R12b`, the limit counts Unicode scalars in `description` followed by `when_to_use`; `matchedBytes` counts both UTF-8 values and `estSaveBytes` counts only bytes past the limit. `Completeness: incomplete` signals that the static model could not account for everything (a modeled runtime limit can trigger this even with `Skips: 0`).

<details>
<summary><strong>Example: incomplete report with 0 findings (exit 1 from security skips)</strong></summary>

Run from the repository root against `tests/corpus/dev/sec_p02_runtime_spoof_and_security_skips/project`:

```bash
./target/release/acg check --project tests/corpus/dev/sec_p02_runtime_spoof_and_security_skips/project --scope project --no-path-probe
```

```text
acg v1.0.1 (claude / claude-2026.12)
Completeness: incomplete | Prefix: 14 B (~3 proxy tok/turn, 0.00% of 200000 window)
Budget bar: [------------------------] | Rules: 14 B | Imports: 0 B | Skills: 0 B | EstSave: 0 B (on-demand: 0 B)
Findings: 0 error, 0 warn, 0 info | Suppressed: 0 | Skips: 2
Note: detected additional modeled runtime config (antigravity); --runtime auto evaluated 'claude' only (re-run with --runtime <profile> to check each profile).

Skips:
  [SECURITY] invalid_utf8 (.agents/rules/badutf8.md) - File contains invalid UTF-8 byte sequences.
  [SECURITY] duplicate_json_key (.mcp.json) - Claude MCP config error at 1:39: Duplicate key detected in JSON object.
```

**Integration test only:** The [test harness](tests/common/mod.rs) joins split synthetic data into a temporary copy that also triggers an `R09a` error in `.agents/rules/hidden.md`; the checked-in fixture above does not.

</details>

---

## Supported Runtimes

Pin `--runtime antigravity|claude|opencode` or use `--runtime auto` (single profile only — see [Multi-runtime CI](#multi-runtime-ci)). Under `--runtime auto`, detected Cursor, GitHub Copilot, or Codex CLI markers emit a non-blocking `unsupported_runtime_detected:<tool>` notice (pass an explicit `--runtime` to silence). Override a snapshot profile with `--runtime-profile` (for example `antigravity-2026.12-eager` for eager MCP modeling). See the [runtime source register](docs/references.md#runtime-source-register) for check dates and scope.

| Runtime | Profile | Always-On Rules & Memory | Skills & Gating | MCP & Hooks |
|---|---|---|---|---|
| **Antigravity** | `antigravity-2026.12` (or `-eager`) | `GEMINI.md`, `AGENTS.md`, `.agents/rules/*.md` (4 triggers, `24,000 B` raw cap, `@[label](path)` includes, 20k-token demotion) | `.agents/skills/*/SKILL.md` (`disable-model-invocation: true` modeled as unlisted; verify installed runtime; recursive `references/**/*.md`) | `mcp_config.json`, `.agents/hooks.json`, 1-level JSON manifests |
| **Claude Code** | `claude-2026.12` | `CLAUDE.md`, `CLAUDE.local.md`, `.claude/CLAUDE.md`, conditional `AGENTS.md` fallback, `.claude/rules/**/*.md`, `MEMORY.md` (`200` lines / `25,600 B`), `claudeMdExcludes`, 4-hop `@import` | `.claude/skills/*/SKILL.md`, `.claude/commands/*.md`, `skillListingMaxDescChars` (default `1,536` chars across `description` and `when_to_use`) | `.mcp.json`, `~/.claude.json` (`ENABLE_TOOL_SEARCH`, `alwaysLoad`), `settings.json` hooks |
| **OpenCode** | `opencode-2026.12` (V1 + V2) | Global `~/.config/opencode/AGENTS.md` (or `~/.claude/CLAUDE.md` fallback), project `AGENTS.md` (`CLAUDE.md` fallback), `instructions[]` globs (remote HTTP(S) URLs emit sanitized `SKIP`) | `.opencode/skills/`, `.claude/skills/`, `.agents/skills/` (4 hide rules; `ask` remains advertised) | `opencode.json` / `opencode.jsonc` (JSONC V1+V2, Code Mode, `oauth.client_secret`) |

The Claude profile falls back to `AGENTS.md` at the project root only when `CLAUDE.md`, `CLAUDE.local.md`, and `.claude/CLAUDE.md` are all absent (and similarly in nested source directories when neither `CLAUDE.md` nor `CLAUDE.local.md` is present).

---

## What `acg` Is Not

- **Scan scope:** Checks recognized [runtime configurations](#supported-runtimes) and supported local references, not every Markdown, JSON, or source file. Pair it with a source secret scanner.
- **Nested discovery:** Excludes `tests/`, `fixtures/`, `examples/`, and `agents/` at the project root, plus ordinary dot-prefixed directories, selected dependency/build directories, and non-config directory links at any depth. Recognized agent directories are scanned separately. `--scan-examples` raises `R09a` inside closed Markdown fences from `warn` to `error` without changing directory discovery. See [full scope](SECURITY.md#nested-discovery).
- **Foreign `.mcp.json` files:** Any `.mcp.json` in scope is scanned regardless of owner. In `v1.0.1`, a Codex-style `bearer_token_env_var` field triggers `R09b`; exempt known foreign files via `r09AllowlistedFiles` in a trusted `--config`. Codex CLI remains outside `v1.0.1`.
- **No billing estimate:** `proxy tok` uses `bytes / 4` (not a model tokenizer) and `EstSave` estimates removable startup-prefix bytes. Actual cost depends on provider, model, session, and caching.
- **Not a semantic checker or auto-fixer:** Never edits files and cannot prove prose rules do not contradict each other (optional manual prompt: [docs/contradiction-audit-prompt.md](docs/contradiction-audit-prompt.md)).
- **Not a live runtime emulator:** Does not fetch remote instructions or live MCP schemas. Inspect both `unmeasuredSources` and `skips` in JSON (remote OpenCode instructions emit `incomplete_remote_instructions` in `skips`, SARIF `toolExecutionNotifications`, and Markdown **Skips**).
- **When another tool fits better:** Choose a multi-editor linter such as `agent-sh/agnix` (`v0.66.2`: `788` rules including `AGY-RL-003`, IDE LSP diagnostics, `--fix` rewriting, `451` `Cargo.lock` packages, opt-in telemetry, checksum-only download script) if your team primarily uses Cursor, GitHub Copilot, or Codex CLI or wants IDE LSP diagnostics and `--fix` rewriting. Choose `snyk/agent-scan` or `cisco-ai-defense/skill-scanner` when auditing untrusted third-party skills or MCP servers for prompt injection, tool poisoning, or malware. Keep `gitleaks` / `trufflehog` for repo-wide and git-history secret scanning.

### How `acg` Fits Alongside Existing Gates

| Tool | Primary Plane | What It Catches | Runtime Dependencies |
|---|---|---|---|
| **`acg`** | Agent configs (`Antigravity`, `Claude Code`, `OpenCode`) | Silent truncation (`24,000 B`), invalid triggers, include cycles, skill shadowing, startup bloat, Trojan Source BiDi, config-aware credentials, tamper-resistant `R09*` + `16` fail-closed security skips | `1` package in `Cargo.lock` (`0` external crates, `#![forbid(unsafe_code)]`), offline read-only zero-telemetry binary (`~1.3 MiB`) |
| **Multi-editor agent linters & LSPs** (e.g., `agent-sh/agnix v0.66.2`) | Broad agent configs (`Cursor`, `Copilot`, `Codex`, `Antigravity`, `Claude Code`, `OpenCode`) | Multi-editor config linting (`788` rules incl. `AGY-RL-003`), IDE LSP diagnostics, and auto-fix rewriting (`--fix`) | `451` `Cargo.lock` packages, opt-in telemetry, checksum-only download script / IDE plugins |
| **Agent threat & malware scanners** (e.g., `snyk/agent-scan`, Cisco `skill-scanner`) | Third-party skills & MCP servers | Prompt injection, tool poisoning, rug-pull, and skill malware analysis | Hybrid cloud API or multi-engine Python/YARA/LLM stack |
| **`gitleaks` / `trufflehog`** | Application source & git history | Generic & provider secrets across codebases and commits | Go binary (optional live verification) |
| **`CodeQL` / `semgrep`** | Application source & dataflow | Code vulnerabilities, taint flow, language-level bugs | Build/analysis toolchain |

---

## Local Profiling (`scan`) vs. CI Gate (`check`)

`acg` never modifies target files. Only explicit `--save <path>`, `--out-sarif <path>`, and `--out-markdown <path>` write report files, rejecting paths inside protected project/agent config roots and the active `--config` file.

- `--project` defaults to the current working directory. `scan` defaults to `--scope effective` (user + project), `check` to `--scope project`. Both default to `--turns-per-day 80` and `--window-tokens 200000`.
- `--no-path-probe` skips `PATH`/`PATHEXT` probing for MCP servers (`R04`) — recommended in minimal CI containers.
- `--compact` (or `ACG_NO_LOGO=1`) omits the bottom ANSI logo in rich TTY mode while keeping boxed cards; `COLUMNS < 82` automatically falls back to plain ASCII.
- Supported formats: `pretty` (default), `json` (schema `1.0`), `sarif` (SARIF `2.1.0`), and `markdown` (escaped PR summary). Run `acg --help` for every flag, and see [examples/AGENTS.minimal.md](examples/AGENTS.minimal.md) or [docs/config.md](docs/config.md) for starter configs.

```bash
# Local effective-layer profile (exits 0 on valid execution)
acg scan --project . --no-path-probe

# Save and compare a baseline OUTSIDE the protected project root (Windows: $env:TEMP\acg-baseline.json)
acg scan --project . --format json --save /tmp/acg-baseline.json
acg scan --project . --format markdown --compare /tmp/acg-baseline.json

# CI gate (0 = pass, 1 = policy/security-skip failure, 2 = CLI/config/internal error or all_inputs_skipped)
acg check --project . --fail-on error --scan-examples --skip-policy warn --no-path-probe
acg check --project . --config /path/to/base-branch/acg.config.json --format sarif > acg.sarif
```

<a id="large-reports"></a>
<details>
<summary><strong>Large report truncation and size caps</strong></summary>

`check` evaluates all findings and skips before selecting details for display. Reports display up to 500 findings, 500 skips, and 500 unmeasured sources (long records can lower those counts), prioritizing active errors and security-relevant skips. `suppressedCount`, savings, and comparisons use the full scan.

When details are omitted, `completeness` becomes `incomplete` and `reportTruncated` reports omitted counts by rule (without changing the exit decision). `--save` writes that same JSON; `--compare` rejects a truncated baseline with `compare_truncated` (exit `2`). Reports exceeding 2,000,000 bytes exit `2` with `report_too_large` before writing a snapshot.

</details>

---

## Installation

**`v1.0.1`:** Prebuilt binaries are published with `SHA256SUMS` and GitHub build provenance attestations (`gh >= 2.49`; see [docs/release.md](docs/release.md)). The five self-contained binaries are static `musl` Linux (`x86_64` / `aarch64`), static-CRT Windows (`x86_64`), and macOS (`aarch64` / `x86_64`, which are unsigned and not notarized).

<details>
<summary><strong>Linux (x86_64 / ARM64) — curl + attestation + SHA-256</strong></summary>

```bash
# Linux (x86_64 / ARM64)
(
set -euo pipefail
BASE="https://github.com/kairahann/agent-config-gate/releases/download/v1.0.1"
case "$(uname -m)" in
  x86_64)        BIN="acg-x86_64-unknown-linux-musl" ;;
  aarch64|arm64) BIN="acg-aarch64-unknown-linux-musl" ;;
  *) echo "Unsupported Linux arch: $(uname -m)" >&2; exit 1 ;;
esac
curl -fsSLO "${BASE}/${BIN}"
curl -fsSLO "${BASE}/SHA256SUMS"
gh attestation verify "${BIN}" --repo kairahann/agent-config-gate
entry=$(LC_ALL=C awk -v bin="${BIN}" '
  length($1) == 64 && $1 ~ /^[0-9a-fA-F]+$/ && $0 == $1 "  " bin { line = $0; n++ }
  END { if (n != 1) exit 1; print line }
' SHA256SUMS)
printf '%s\n' "$entry" | sha256sum -c -
install -m 0755 "${BIN}" ./acg

./acg scan --project . --no-path-probe
./acg check --project . --fail-on error --scan-examples --no-path-probe
)
```

</details>

<details>
<summary><strong>Windows PowerShell (x86_64) — attestation + SHA-256</strong></summary>

```powershell
# Windows PowerShell (x86_64) — requires GitHub CLI >= 2.49 for attestation verify
$ErrorActionPreference = "Stop"
$base = "https://github.com/kairahann/agent-config-gate/releases/download/v1.0.1"
$asset = "acg-x86_64-pc-windows-msvc.exe"
Invoke-WebRequest "$base/$asset" -OutFile acg.exe
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS
gh attestation verify acg.exe --repo kairahann/agent-config-gate
if ($LASTEXITCODE -ne 0) { throw "Attestation verification failed — do not run" }
$matches = @(Select-String -Path SHA256SUMS -Pattern ('^[0-9a-fA-F]{64}  ' + [regex]::Escape($asset) + '$'))
if ($matches.Count -ne 1) { throw "Expected exactly one SHA256SUMS entry for $asset" }
$want = ($matches[0].Line -split '\s+')[0].ToLowerInvariant()
$got = (Get-FileHash acg.exe -Algorithm SHA256).Hash.ToLowerInvariant()
if ($got -ne $want) { throw "SHA256 mismatch — do not run" }
.\acg.exe check --project . --fail-on error --scan-examples --no-path-probe
```

</details>

<details>
<summary><strong>macOS (Apple Silicon / Intel) — unsigned, verify before running</strong></summary>

The macOS binaries are unsigned and not notarized. Verify both provenance and checksum before running them.

```bash
# macOS (Apple Silicon / Intel)
(
set -euo pipefail
BASE="https://github.com/kairahann/agent-config-gate/releases/download/v1.0.1"
case "$(uname -m)" in
  arm64|aarch64) BIN="acg-aarch64-apple-darwin" ;;
  x86_64)        BIN="acg-x86_64-apple-darwin" ;;
  *) echo "Unsupported macOS arch: $(uname -m)" >&2; exit 1 ;;
esac
curl -fsSLO "${BASE}/${BIN}"
curl -fsSLO "${BASE}/SHA256SUMS"
gh attestation verify "${BIN}" --repo kairahann/agent-config-gate
entry=$(LC_ALL=C awk -v bin="${BIN}" '
  length($1) == 64 && $1 ~ /^[0-9a-fA-F]+$/ && $0 == $1 "  " bin { line = $0; n++ }
  END { if (n != 1) exit 1; print line }
' SHA256SUMS)
printf '%s\n' "$entry" | shasum -a 256 -c -
# Only if downloaded via browser and quarantined by Gatekeeper (run BEFORE install):
# xattr -d com.apple.quarantine "${BIN}"
install -m 0755 "${BIN}" ./acg
)
```

</details>

**Install via Homebrew (macOS / Linux):**

```bash
brew install kairahann/tap/acg
acg --version
```

**Install via Cargo (`v1.0.1`):**

```bash
cargo install agent-config-gate --locked
# Or from pinned git tag:
# cargo install --git https://github.com/kairahann/agent-config-gate --tag v1.0.1 --locked
acg scan --project . --no-path-probe
```

---

## GitHub Actions (SARIF + Policy Gate)

Use the composite action (`kairahann/agent-config-gate@v1`) for automatic binary verification (`gh attestation verify` + `SHA256SUMS`), `GITHUB_STEP_SUMMARY`, PR Budget Diffs (`compare-base: true`), optional sticky PR comments (`comment: true`), and SARIF uploads. See [docs/github-action.md](docs/github-action.md) for the full input/output reference, multi-runtime matrix, and trusted base-branch `--config` setup.

```yaml
name: Agent Config Gate
on: [pull_request]

permissions:
  contents: read
  actions: read

jobs:
  acg:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0
        with:
          fetch-depth: 0
      - uses: kairahann/agent-config-gate@v1
        with:
          compare-base: 'true' # writes Baseline Diff table to GITHUB_STEP_SUMMARY (fork-safe)
          # config: ${{ runner.temp }}/base-acg.config.json # untrusted PRs: fetch from protected base branch
          # comment: 'true'    # add permissions: pull-requests: write for one bot-authored sticky same-repo PR comment
          # upload-sarif: 'true' # add permissions: security-events: write
```

- **Untrusted PRs:** Fetch `acg.config.json` from the protected base branch and pass it via `config:` so PRs cannot alter non-`R09` policy thresholds (`R09*` can never be disabled or downgraded in-tree). See [trusted base-branch policy](docs/github-action.md#trusted-base-branch-policy-config).
- **Multi-runtime repositories:** Use `strategy.matrix` with `runtime: ${{ matrix.runtime }}`; the action isolates Code Scanning SARIF categories (`acg-<runtime>`), fork artifacts (`acg-sarif-<runtime>`), and bot-authored sticky PR comment markers (`<!-- agent-config-gate-pr-comment:<runtime> -->`) per runtime. See [multi-runtime matrix](docs/github-action.md#multi-runtime-matrix).

<details>
<summary><strong>Manual SHA-pinned workflow YAML (without the composite action)</strong></summary>

```yaml
name: Agent Config Gate
on: [pull_request]

permissions:
  contents: read
  actions: read
  security-events: write

jobs:
  acg:
    runs-on: ubuntu-latest
    env:
      ACG_VERSION: v1.0.1
      ACG_BIN: acg-x86_64-unknown-linux-musl
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0

      - name: Download and verify acg release binary
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          set -euo pipefail
          BASE="https://github.com/kairahann/agent-config-gate/releases/download/${ACG_VERSION}"
          curl -fsSLO "${BASE}/${ACG_BIN}"
          curl -fsSLO "${BASE}/SHA256SUMS"
          gh attestation verify "${ACG_BIN}" --repo kairahann/agent-config-gate
          entry=$(LC_ALL=C awk -v bin="${ACG_BIN}" '
            length($1) == 64 && $1 ~ /^[0-9a-fA-F]+$/ && $0 == $1 "  " bin { line = $0; n++ }
            END { if (n != 1) exit 1; print line }
          ' SHA256SUMS)
          printf '%s\n' "$entry" | sha256sum -c -
          chmod +x "${ACG_BIN}"

      # SECURITY: for untrusted PRs, fetch acg.config.json from the protected base branch and pass --config.
      # Without --config, in-tree acg.config.json can still configure non-R09 rules (R09* can never be disabled).
      - name: Run policy gate (SARIF)
        id: gate
        run: |
          set +e
          ./"${ACG_BIN}" check \
            --project . \
            --scope project \
            --fail-on error \
            --scan-examples \
            --no-path-probe \
            --format sarif > acg.sarif
          ec=$?
          if [ "${ec}" -eq 0 ] || [ "${ec}" -eq 1 ]; then
            echo "sarif_ready=true" >> "${GITHUB_OUTPUT}"
          else
            echo "sarif_ready=false" >> "${GITHUB_OUTPUT}"
          fi
          exit "${ec}"

      - name: Upload SARIF to GitHub Code Scanning (same-repo PRs)
        if: always() && steps.gate.outputs.sarif_ready == 'true' && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository)
        uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4
        with:
          sarif_file: acg.sarif

      - name: Upload SARIF artifact (fork PRs)
        if: always() && steps.gate.outputs.sarif_ready == 'true' && github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name != github.repository
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: acg-sarif
          path: acg.sarif
```

</details>

- **Fork pull requests:** GitHub documents a [Code Scanning upload exception](https://docs.github.com/en/code-security/reference/code-scanning/troubleshoot-analysis-errors/resource-not-accessible) for `pull_request` runs. This workflow uploads a workflow artifact for fork PRs and Code Scanning results for same-repo PRs while keeping the exit code intact.
- **Policy source:** Without `--config`, the workflow uses the checked-out `acg.config.json`. A PR can adjust non-security rules such as `R12a`, never `R09*`. For a fixed policy, fetch a trusted config from the protected base branch, fail if retrieval fails, and pass [`--config`](docs/config.md).
- **Fenced code blocks:** `--scan-examples` fails closed on real-format provider tokens inside closed Markdown fences (known placeholders stay exempt). Omit it to downgrade closed-fence tokens to `warn` (unclosed fences stay `error`), or allowlist fixtures via `r09AllowlistedFiles` in a trusted `--config`.
- **Private repositories:** `upload-sarif@v4` needs `actions: read` and **GitHub Code Security** (or **Advanced Security**); otherwise emit `--format pretty` or `--format markdown`.
- **Supply-chain pinning:** Review updates to the 40-char action SHAs and pin the expected SHA-256 digest of `ACG_BIN` before protecting branches.

---

## Optional pre-commit hook

The [native Git hook](examples/git-hooks/README.md) runs `acg check` on the full working project (including unstaged changes) using a local binary — no framework required. See [setup and removal](docs/pre-commit.md).

---

## Rule Matrix (`R01–R14`)

<details>
<summary><strong>Expand full rule matrix (14 parent rules across 17 rows; 25 configurable IDs)</strong></summary>

| Rule | Category | Default Severity | What It Checks |
|---|---|---|---|
| `R01` | `budget` | `warn` | Modeled startup prefix exceeds `maxActiveBytes` (`7,500 B`, `policy-default`) or Antigravity 20,000-token rule demotion cutoff. |
| `R02` | `duplication` | `warn` | Exact normalized duplicate lines (`>= 25 B`, skipping fences, indented/inline code, and table separators), splitting prefix vs. on-demand savings. |
| `R03` | `collision` | `error` / `warn` / `info` | Same-layer duplicate advertised skill ID (`error`), cross-layer shadow (`info`), OpenCode mirror (`info`), description Jaccard `>= 0.5` (`warn`). |
| `R04` | `mcp` | `warn` / `info` | Static catalog token range (`catalog-2026.12`), active server cap (`> 8`), non-deferred token tax (`> 12,000`), `PATH`/`PATHEXT` check (`info`, off with `--no-path-probe`), duplicate browser servers. |
| `R05` | `reference` | `error` / `warn` | Root-escaping `..` links (`error`), missing local `references/` files (`error`), unknown `/slash` command invocations (`warn`). |
| `R06` | `gating` | `warn` | Advertised skill frontmatter `> maxSkillFmBytes` (`220 B`) or rare-domain keywords (manual-gating candidates). |
| `R07` | `leak` | `warn` / `info` | Cross-runtime config path references via ASCII-folding Aho-Corasick. |
| `R08` | `frontmatter` | `error` / `info` / `SKIP` | `R08a`: invalid/missing Antigravity `trigger` (`always_on`, `model_decision`, `glob`, `manual`). `R08b`: malformed YAML (`error`), missing Antigravity skill name (`info`), valid out-of-subset YAML (`SKIP`). |
| `R09a` | `security` | `error` / `warn` | Byte-validated provider secrets (OpenAI, Anthropic, GitHub classic/PAT/OAuth/user/refresh/`ghs_` legacy 36-char and 3-part dot-delimited installation tokens, AWS `AKIA`, Google `AIza`, PEM private keys; closed fences `warn` unless `--scan-examples`, unclosed `error`). |
| `R09b` | `security` | `error` | Secret-named JSON/JSONC fields, CLI `args`/`command` (`-H`/`--header`, `-e`/`--env`, inline `KEY=VAL`), URL `userinfo`/`query`/`fragment`, and `${VAR:-default}` shell defaults. See exemption scope note below. |
| `R09c` | `security` | `error` / `warn` | Trojan Source BiDi overrides/isolates (`error`), non-emoji Unicode Tags (UTS #51 exempt), and suspicious invisible/joiner runs (UTS #55), bounded per file. |
| `R09d` | `security` | `warn` | Static indicators in skill/agent frontmatter (raw-header fallback on malformed/unsupported YAML). The default `warn` can be raised to `error`; advisory only, not semantic detection. |
| `R10` | `import` | `error` / `SKIP` | Missing local includes/imports, cycle detection, hop/depth/byte caps, and disallowed external/remote imports (`SKIP`). |
| `R11` | `dead_code` | `warn` / `info` | Unreachable Claude skills (`disable-model-invocation: true` + `user-invocable: false`) and unreferenced `references/**/*.md`. |
| `R12` | `truncation` | `error` / `warn` | `R12a` Antigravity `24,000 B` raw rule cap after includes (`error`); `R12b` Unicode scalars across `description` and `when_to_use` for advertised Claude skills (`skillListingMaxDescChars`, default `warn`, raisable to `error`); `R12c` skill body preload (`24,000 B`) and single-read ceiling (`46,080 B` / `800 lines`). |
| `R13` | `hygiene` | `warn` / `info` | `R13` flags mixed OpenCode V1+V2 schemas. `R13a` counts bullet and numbered items (defaults: `> 60` `info`, `> 120` `warn`; can be raised to `error`). `R13b` flags missing local hook scripts in `hooks.json` and Claude `settings.json`. |
| `R14` | `policy` | `warn` | Opt-in repository forbidden literals (`r14ForbiddenLiterals`) matched with scalar word boundaries. |

**`R09b` scope & exemptions:**

- **Inspected surfaces:** `env`, `environment`, `headers` (case-insensitive), server-level `apiKey`/`token`/`secret`, and `oauth.client_secret`.
- **Narrow exemptions:** Pure `$VAR`, `${VAR}`, `{env:...}`, `{file:...}`, bare `PWD`, permission effects (`"allow"`, `"deny"`, `"ask"`), unambiguous auth/acquisition mode words (plus selector-specific words on `*_MODE`/`*_TYPE`/`*_METHOD`/`*_SCHEME`/`*_FLOW`/`*_STRATEGY`/`*_SOURCE`/`*_STORAGE`/`*_BACKEND` keys), plain non-token URL usernames without `:` (and non-provider SSH-family usernames), top-level `impressionKey`/`claudeCodeFirstTokenDate` strings only in real user-layer `~/.claude.json`, and in `opencode.json(c)` only a top-level `provider`/`providers` entry's `settings`/`options` `apiKey` equal to unpadded `local` (case-insensitive) paired with an `http(s)` localhost/loopback `baseURL`. Existing whole-value placeholder rules still apply.
- **Always fail-closed:** Weak credential-key words (`default`/`system`), `Bearer` payloads, `oauth.client_secret`, `user:pass@`, `token:@`, project-layer decoys, impostor user configs, MCP `env`/`headers`, nested `provider` keys, and whitespace-padded values.

</details>

---

## Security Model & Trust Boundaries

- **Shared security checks:** Regardless of `--runtime` or `--no-mcp`, `R09*` scans in-scope configs across all three profiles, including local includes, `@import`s, OpenCode `instructions[]`/skills, and Antigravity manifests. [Nested discovery](SECURITY.md#nested-discovery) defines separate traversal limits.
- **Fail-Closed Skips (`check`):** All `16` `securityRelevant: true` skips (`file_too_large`, `symlink_skipped`, `non_regular_file`, `invalid_utf8`, `malformed_target_json`, `duplicate_json_key`, `lone_surrogate`, `json_depth_cap`, `json_items_cap`, `ac_match_cap_reached`, `max_files_cap`, `max_total_bytes_cap`, `max_depth_cap`, `inconsistent_snapshot`, `unreadable_file`, `cloud_placeholder_skipped`) block a pass regardless of `--skip-policy` (see [exit codes](#what-blocks-a-merge) for `all_inputs_skipped`).
- **R09 policy:** Settings cannot disable or downgrade `R09a`–`R09d`, and inline suppression is forbidden. A trusted `--config` can exempt files from findings via `r09AllowlistedFiles` (never from skips).
- **User Config Tolerance:** Empty or whitespace-only optional JSON config files are treated as empty objects only in the user layer. Project-layer loaders and union validation stay strict (`malformed_target_json`).
- **Untrusted In-Tree `acg.config.json`:** Cannot disable or lower `R09*` (including parent `"R09": "warn"`, exits `2`). A non-empty `r09AllowlistedFiles` list or `allowExternalImports: true` is ignored and emits a non-suppressible `R09` warning; the defaults `[]` and `false` do not trigger this warning. These settings take effect only via out-of-band `--config` (see [docs/config.md](docs/config.md)).
- **Inline Suppressions:** `<!-- acg-ignore R02 -->` and `<!-- acg-ignore-start ... -->` apply only to non-security rules; suppressing `R09*` inline emits a non-suppressible `R09` warning.
- **Global Redaction & Panic Safety:** Repo-derived strings entering JSON, SARIF, Markdown, pretty output, and `--save` pass through central redaction (stripping URL credentials/queries/fragments, masking secrets as `***[REDACTED len=N]`, removing C0/ESC control bytes). A custom `panic::set_hook` prevents panic payloads from leaking repository contents to `stderr`.

---

## Verification

The full offline test suite requires **Git 2.36 or newer** on `PATH` (used by `git hook run` in a temporary repo; you do not need to install the hook locally).

```bash
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo test --offline --locked -- --skip layer5_scale_bench
cargo test --offline --locked --release --test scale_bench_tests -- --nocapture
```

<details>
<summary><strong>Conformance suites, corpus scope, and benchmark details</strong></summary>

- **Zero third-party Rust dependencies:** `Cargo.lock` contains one package (`agent-config-gate`), crate roots and integration tests declare `#![forbid(unsafe_code)]`, MSRV is `1.75`, and the local Windows x86_64 MSVC release binary (`opt-level = "s"`) is about 1.3 MiB.
- **Comparing reports:** Use identical input bytes, the same scope, profile, and output settings for `scan` and `check` (`effective` vs. `project` defaults differ). Modeled text normalizes line endings, but `rawFileBytes` can change across LF, CRLF, and UTF-8 BOM checkouts.
- **Parser conformance:** Vendored MIT `JSONTestSuite` (`318/318`: `93` `y_` ok + `2` deliberate duplicate-key rejections, `188` `n_` rejected, `35` `i_` handled per policy) and MIT `yaml-test-suite` (`402/402` executed; `27` exact parses, `281` valid out-of-subset -> `UnsupportedSubset` `SKIP`, `0` valid misclassified as `Malformed`, `94` errors rejected — not full YAML 1.2 support).
- **Regression corpus & property tests:** `30/30` dev fixtures, SHA256-locked synthetic corpus (`tests/corpus/test/`, `308/308` files), and seeded `SplitMix64` harness (`tests/prop_tests.rs`, `ACG_PROP_SEED`). All 60 clean synthetic repos passed without false positives; `15/15` labeled cases passed and `15/15` expected finding groups matched (`0 FP / 0 FN`). These are regression checks, not field accuracy estimates (see [docs/references.md](docs/references.md)).
- **Performance:** Historical [Windows Sandbox baseline](docs/references.md) (2026-12-14, 200 skills): `170.15 ms` cold, `177.31 ms` warm median, `9.41 ms` in memory. Release gate enforces `< 50 ms` in memory and a 10-run warm median `< 1000 ms` by default (`ACG_BENCH_MAX_MS` adjusts only the latter).
- **Large reports:** Two ~1.9 MB repetitive instruction files must each finish under 10 s and emit at most 2,000,000 bytes of valid JSON (CLI handler including serialization, excluding process startup/terminal I/O).

</details>

---

## Roadmap

- **`v1.0.x`:** Maintenance fixes, real-world repository calibration, and automated Homebrew tap updates from `packaging/homebrew/acg.rb.tmpl`.
- **`v1.1`:** Adapters for **Cursor** (`.cursor/rules/*.mdc`, `.cursor/mcp.json`), **GitHub Copilot** (`.github/copilot-instructions.md`), and **Codex CLI** (excluding env-var pointer fields such as `bearer_token_env_var` from plaintext-secret classification), plus opt-in `acg fix --dry-run` unified diffs.

---

## Author & Support

I built `acg` as a first-year university student originally for my own AI agent setups, then open-sourced it so other developers could benefit too. `v1.0.1` is validated against offline conformance suites and a synthetic regression corpus rather than broad field deployments yet. If you want to try it safely on a real repository, start with non-blocking `acg scan` and [open an issue](https://github.com/kairahann/agent-config-gate/issues) for any bug or false positive (or use [private vulnerability reporting](SECURITY.md#reporting-a-vulnerability) for security issues). I actively monitor reports and prioritize fast, thorough fixes.

If `acg` saves you time and you would like to support its maintenance and future open-source tools, you can sponsor my work on [GitHub Sponsors](https://github.com/sponsors/kairahann).

---

## Documentation, Security & License

- [docs/config.md](docs/config.md) — `acg.config.json` schema and in-tree vs. `--config` trust boundaries.
- [docs/github-action.md](docs/github-action.md) — Composite GitHub Action guide, PR Budget Diffs, and sticky comments.
- [docs/references.md](docs/references.md) — Citations, provenance tags, and calibration record.
- [docs/methodology.md](docs/methodology.md) — Progressive disclosure, manual gating, and negative-ROI lessons.
- [docs/release.md](docs/release.md) — Verification, macOS Gatekeeper notes, and tag-fail rollback policy.
- [docs/contradiction-audit-prompt.md](docs/contradiction-audit-prompt.md) — Optional read-only LLM audit prompt for semantic contradictions.
- [examples/AGENTS.minimal.md](examples/AGENTS.minimal.md) — Minimal starter `AGENTS.md`.
- [SECURITY.md](SECURITY.md) — Disclosure process, response targets, and trust boundaries.
- [CHANGELOG.md](CHANGELOG.md) — Release history.
- Licensed under **Apache-2.0** — see [LICENSE](LICENSE). Vendored conformance suites under `tests/conformance/` retain their upstream MIT `LICENSE` files.
