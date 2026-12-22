<h1 align="center">
  <img alt="acg — Agent Config Gate" src="docs/assets/acg-banner-dark.png" width="100%" />
</h1>

<p align="center">
  <strong>Inspect AI agent configs offline. Block unsafe merges before an agent ever reads them.</strong><br />
  <code>acg</code> is a read-only, fail-closed CI gate for Antigravity, Claude Code, OpenCode, Cursor, and GitHub Copilot configs. It ships with <code>0</code> external crates (<code>1</code> package in <code>Cargo.lock</code>) and <code>#![forbid(unsafe_code)]</code>. Tamper-locked <code>R09*</code> rules cannot be disabled in-tree, and security-relevant skips exit <code>1</code>.
</p>

<p align="center">
  <a href="Cargo.toml"><img alt="Rust 1.75+ MSRV" src="docs/assets/acg-pill-rust.svg" /></a>
  <a href="Cargo.lock"><img alt="0 external crates" src="docs/assets/acg-pill-crates.svg" /></a>
  <a href="SECURITY.md"><img alt="Offline and read-only" src="docs/assets/acg-pill-mode.svg" /></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="docs/assets/acg-pill-license.svg" /></a>
  <a href="https://crates.io/crates/agent-config-gate"><img alt="crates.io" src="docs/assets/acg-pill-cratesio.svg" /></a>
  <a href="https://github.com/kairahann/homebrew-tap"><img alt="Homebrew: kairahann/tap" src="docs/assets/acg-pill-homebrew.svg" /></a>
  <a href="https://x.com/AgentConfigGate"><img alt="X: @AgentConfigGate" src="docs/assets/acg-pill-x.svg" /></a>
</p>

```console
$ acg check --project examples/demo/before --scope project --runtime antigravity --no-path-probe
  [error] R08a .agents/rules/coding-style.md:1:1 - Invalid Antigravity trigger 'alwaysOn'; expected one of always_on, model_decision, glob, manual.
         Fix: Add a valid frontmatter 'trigger' (always_on, model_decision, glob, or manual).
# exit 1

$ acg check --project examples/demo/after --scope project --runtime antigravity --no-path-probe
Findings: 0 error, 0 warn, 0 info | Suppressed: 0 | Skips: 0
# exit 0
```

<p align="center">
  Install via Cargo or Homebrew, or build offline from source:
</p>

```bash
cargo install agent-config-gate --locked
# or: brew install kairahann/tap/acg
# or: cargo build --offline --locked --release
```

<p align="center">
  Read the <a href="SECURITY.md">security model</a>, <a href="docs/known-limits.md">known limits</a>, <a href="docs/field-audit.md">OSS field audit</a>, and <a href="docs/github-action.md">GitHub Action guide</a> before wiring CI.
</p>

## Policy Gate

<img alt="acg policy gate flow: Antigravity, Claude Code, OpenCode, Cursor and GitHub Copilot configs pass offline through the acg Static Gate (R01–R14, R09*) to Exit 0 Pass, Exit 1 Block, or Exit 2 Block" src="docs/assets/acg-flow-dark.png" width="100%" />

## Exit Codes

| Condition | Exit | Meaning |
|---|---:|---|
| No blocking findings or security skips | `0` | Pass |
| Blocking finding (`--fail-on error\|warn`) or security-relevant skip | `1` | Merge blocked |
| CLI/config error, oversized output, or all inputs skipped without `--allow-empty` | `2` | Error |

`scan` always exits **`0`** on completion. `check` enforces policy. `16` `securityRelevant: true` skip codes (such as duplicate JSON keys in `.mcp.json`, symlink skips, and unreadable files) exit **`1`** regardless of `--skip-policy` or `--fail-on-new`.

## Supported Runtimes

Pin `--runtime antigravity|claude|opencode|cursor|copilot`, use `--runtime detected` to evaluate every detected modeled runtime in one pass (with one deduplicated `acg/security` SARIF run), or use `--runtime auto` (single-profile precedence: `claude` > `opencode` > `antigravity` > `cursor` > `copilot`).

| Runtime | Profile | Primary Paths |
|---|---|---|
| Antigravity | `antigravity-2026.12` | `GEMINI.md`, `AGENTS.md`, `.agents/rules/*.md`, `.agents/skills/*/SKILL.md`, `mcp_config.json`, `.agents/hooks.json` |
| Claude Code | `claude-2026.12` | `CLAUDE.md`, `CLAUDE.local.md`, `.claude/rules/**/*.md`, `.claude/skills/*/SKILL.md`, `.claude/commands/*.md`, `.mcp.json`, `.claude/settings.json` |
| OpenCode | `opencode-2026.12` | `AGENTS.md`, `opencode.json` / `opencode.jsonc`, `.opencode/skills/` |
| Cursor | `cursor-2026.12` | `.cursorrules`, `.cursor/rules/**/*.mdc`, `.cursor/mcp.json` (JSONC) |
| GitHub Copilot | `copilot-2026.12` | `.github/copilot-instructions.md`, `.github/instructions/**/*.instructions.md`, `.vscode/mcp.json` (JSONC) |

Codex CLI remains outside the modeled profiles (`unsupported_runtime_detected:codex`).

## Rule Highlights

Run `acg rules` for the live catalog or `acg explain <RULE-ID>` for rationale and remediation.

- Security (tamper-locked, cannot be disabled or downgraded in-tree or via inline `<!-- acg-ignore -->`; exemptions require trusted out-of-band `--config`): **R09a** provider secrets/PGP, **R09b** config/CLI/URL/live `.env` & Markdown URL credentials, **R09c** hidden Unicode/Trojan Source, **R09d** skill metadata injection indicators, **R09e** dangerous hooks (such as `curl | bash` or encoded PowerShell), **R09f** cleartext non-loopback `http://`/`ws://` remote MCP URLs and wildcard tool bypasses.
- Correctness & supply chain: **R04a** (advisory) unpinned `npx`/`uvx` MCP packages, **R05** missing/escaping references, **R08a** invalid Antigravity triggers & **R08b** frontmatter, **R10** include cycles, **R12a** silent `24,000 B` rule truncation & **R12b**/**R12c** runtime caps, **R13b** broken local hook scripts.
- Budget & hygiene: **R01** startup prefix budget, **R02** duplicate lines, **R03** skill collisions, **R04** MCP catalog overhead, **R06** manual-gating candidates, **R07** cross-runtime path leaks, **R11** dead/orphan artifacts, **R13a** constraint density, **R14** custom forbidden literals.

## What `acg` Catches

<img alt="acg check terminal demo on the synthetic Antigravity fixture: R12a flags a 25,514 B expanded rule against the 24,000 B cap as +1,514 B silently truncated, with R08a, R10, R01 and R13b findings and an exit 1 block verdict" src="docs/assets/acg-what-it-catches.gif" width="100%" />

## GitHub Actions & CI

```yaml
- uses: kairahann/agent-config-gate@v1
  with:
    runtime: detected # every detected runtime in one run (or: auto)
    fail-on: error
    skip-policy: warn
    scan-examples: "true"
    no-path-probe: "true"
    compare-base: "true"
    fail-on-new: "true"
```

### Adopt on Existing Repos (Ratchet)

Turn on `acg` without fixing legacy debt first. Block only newly introduced or severity-escalated findings (and optional startup prefix growth):

```bash
acg scan --project . --scope project --runtime detected --no-path-probe --format json --save /tmp/acg-base.json
acg check --project . --scope project --runtime detected --no-path-probe --compare /tmp/acg-base.json --fail-on-new --max-prefix-delta-bytes 0
```

In GitHub Actions, set `compare-base: "true"` and `fail-on-new: "true"` (do not combine `compare-base` with `baseline`). Security-relevant skips still fail closed with exit **`1`**.

Pass a trusted base-branch config via `--config` for untrusted PRs. Only explicit `--save`, `--out-sarif`, and `--out-markdown` write files, always outside protected config roots.

<a id="large-reports"></a>
Large reports exceeding the output byte cap exit **`2`** (`report_too_large`) without writing partial snapshots.

## Field Audit & Docs

- [100-repo public OSS field audit](docs/field-audit.md) — deterministic coverage, latency, prefix sizes, and rule counts on 100 pinned public repos (including documented conservative **R09b** precision tradeoffs).
- [Methodology](docs/methodology.md) and [references](docs/references.md).
- [Configuration](docs/config.md), [security model](SECURITY.md), and [contributing](CONTRIBUTING.md).
- [Changelog](CHANGELOG.md) and [Apache-2.0 license](LICENSE).

## What `acg` Is Not

`acg` never executes hooks, scripts, or MCP servers, never modifies target files, and does not scan arbitrary application source code or git history. `proxy tok` uses `bytes / 4` rather than a provider tokenizer.

When another tool fits better (checked 2026-12-22):
- Broad multi-editor linting, Codex CLI, IDE LSP, or `--fix` rewriting: `agent-sh/agnix` (`v0.66.2`) or org-wide dashboard scanning via Codacy AgentLinter.
- Dynamic or semantic auditing of untrusted third-party skills and MCP servers (prompt injection, tool poisoning, malware): `snyk/agent-scan` or `cisco-ai-defense/skill-scanner`.
- Application source code, git-history secrets, or SAST: `gitleaks` / `trufflehog` and `CodeQL` / `semgrep`.

## License

Licensed under the [Apache License 2.0](LICENSE).

## Note & Support

I built `acg` as a first-year university student originally for my own AI agent setups, then open-sourced it so other developers could benefit too. Beyond offline conformance suites and a frozen regression corpus, it has been audited across 100 pinned public OSS repositories (`docs/field-audit.md`), though real-world team deployments are still early. If you want to try it safely on a live repository, start with non-blocking `acg scan` (or `--fail-on-new` for gradual adoption) and [open an issue](https://github.com/kairahann/agent-config-gate/issues) for any bug or false positive (or use [private vulnerability reporting](https://github.com/kairahann/agent-config-gate/blob/main/SECURITY.md#reporting-a-vulnerability) for security issues). I actively monitor reports and prioritize fast, thorough fixes.

If `acg` saves you time and you would like to support its maintenance and future open-source tools, you can sponsor my work on [GitHub Sponsors](https://github.com/sponsors/kairahann).
