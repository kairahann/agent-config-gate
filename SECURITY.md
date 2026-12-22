# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.1.x` | Yes (best-effort) |
| `1.0.x` | No |

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities. Report them privately through **Security → Advisories → Report a vulnerability** on [GitHub](https://github.com/kairahann/agent-config-gate/security/advisories/new). Keep security reports out of GitHub Issues.

Include:
- Affected `acg` version (`acg --version`) and OS/target.
- Minimal reproduction fixture with real credentials removed.
- Expected and observed exit code, findings, skips, or output leak.

### Response Targets (Best-Effort)

`agent-config-gate` is maintained on a best-effort schedule:
- Initial acknowledgment: within **72 hours**.
- Triage and remediation plan: within **7 days**.
- Coordinated disclosure: patch and advisory published once verified on `main`.

## Security Guarantees and Trust Boundaries

- Offline and read-only by default: `acg` performs zero network I/O and never executes hooks, scripts, or MCP servers. Only explicit `--save <path>`, `--out-sarif <path>`, and `--out-markdown <path>` write files. It rejects empty paths, directories, non-regular targets, duplicate canonical paths, protected project or agent config directories, and the active `--config` file.
- Zero third-party Rust dependencies: `Cargo.lock` contains `1` package (`agent-config-gate`, `0` external crates). `#![forbid(unsafe_code)]` is enforced across crate roots and test binaries.
- Fail-closed security gate (`acg check`): All `16` `securityRelevant: true` skip codes prevent a pass regardless of `--skip-policy`. A completed run with any such skip exits **1**. When all discovered inputs are skipped, `acg check` exits **2** (`all_inputs_skipped`) unless `--allow-empty` is passed. `--allow-empty` does not waive security-relevant skips.
- Untrusted in-tree `acg.config.json`: In-tree config cannot disable or downgrade **R09\*** rules. `r09AllowlistedFiles` and `allowExternalImports` require an explicit `--config <path>` from a trusted base branch. Non-security rules (**R01**–**R08**, **R10**–**R14**) remain configurable in-tree unless overridden via trusted `--config`.
- Global redaction and panic safety: Detected secrets, URL credentials, query strings, and fragments are redacted across JSON, SARIF, Markdown, pretty output, and `--save`. A custom panic hook stops repository content from leaking to `stderr`.
- Release artifact verification: Official `v1.1.0` binaries ship with `SHA256SUMS` and build provenance attestations (see [docs/release.md](docs/release.md)).

### Nested Discovery

The [nested source walk](src/fs_safe/nested.rs) searches subdirectories (including `docs/`) for `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `CLAUDE.local.md`, `.mcp.json`, `opencode.json`, `opencode.jsonc`, and `.cursorrules`. The shared security scan also collects nested agent directories (`.agents`, `.agent`, `_agents`, `_agent`, `.claude`, `.opencode`, `.cursor`). It never walks `.github/` or `.vscode/`. Matching is ASCII case-insensitive before directory exclusions. Top-level scans and local references run separately.

- At the project root only, the walk excludes `tests/`, `fixtures/`, `examples/`, and `agents/`.
- At every depth, it excludes other dot-prefixed directories and `node_modules`, `target`, `dist`, `build`, `out`, `venv`, `__pycache__`, `vendor`, `logs`, `coverage`, and `tmp`. It does not follow directory symlinks or junctions.
- These exclusions define scope and emit no skip entries. `--scan-examples` changes **R09a** severity inside closed Markdown fences, not discovery.
- Exceeding depth `32` or `20000` visited directories emits `max_depth_cap`. Unreadable directories emit `unreadable_file`. Links at nested agent directories emit `symlink_skipped`. These skip codes are security-relevant.

### Static-Analysis Limitations

Static checks do not prove full credential coverage or live runtime parity. In `v1.1.0`, command interpretation (`args`/`command`, headers, env, URLs), dangerous hook checks (**R09e**), MCP transport and wildcard permission checks (**R09f**), credential key coverage, nested OpenCode references, and user-root link handling are bounded static models. Review them separately. A passing `acg check` does not prove every credential or runtime input was found. See [docs/known-limits.md](docs/known-limits.md).

Nested discovery scans any `.mcp.json` in scope regardless of owning tool. Exempt a known foreign file with `r09AllowlistedFiles` in a trusted `--config`.

[Large reports](README.md#large-reports) can omit diagnostic details. Read truncation counts with the exit code. The output byte limit does not bound memory used during analysis.

## Out of Scope

- Agent configs for unmodeled runtimes (such as Codex CLI).
- Secrets inside source code or shell, Python, or JavaScript scripts. Pair `acg` with `gitleaks` or `trufflehog`.
- Live MCP server behavior, remote HTTP(S) instruction fetches, or IDE prompt wrappers.
- Semantic prompt-injection detection beyond **R09d** advisory checks.
