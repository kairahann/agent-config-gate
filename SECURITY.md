# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` | Yes (best-effort) |

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities. Report them privately through GitHub private vulnerability reporting: open the repository's **Security → Advisories → Report a vulnerability** form on [GitHub](https://github.com/kairahann/agent-config-gate/security/advisories/new). Keep security reports out of GitHub Issues.

Include:
- Affected `acg` version (`acg --version`) and OS/target.
- Minimal reproduction fixture (sanitized of any real credentials).
- Expected vs. observed exit code, findings, skips, or output leak.

### Response Targets (Best-Effort)

`agent-config-gate` is maintained on a best-effort open-source schedule:
- Initial acknowledgment: within **72 hours**.
- Triage and remediation plan: within **7 days**.
- Coordinated disclosure: patch and advisory published once verified on `main`.

## Security Guarantees & Trust Boundaries

- **Offline and read-only by default**: `acg` performs zero network I/O and never executes hooks, scripts, or MCP servers. Only explicit `--save <path>`, `--out-sarif <path>`, and `--out-markdown <path>` write report files, rejecting empty paths, existing directories/non-regular targets, duplicate canonical paths, paths inside protected project or agent config directories, and the active `--config` file.
- **Zero third-party Rust dependencies**: `Cargo.lock` contains only `agent-config-gate` (`0` external crates) and `#![forbid(unsafe_code)]` is enforced across crate roots and test binaries.
- **Fail-closed security gate (`check`)**: All `16` `securityRelevant: true` skip types prevent a pass regardless of `--skip-policy`. A completed evaluation with any such skip exits `1`. When all discovered inputs were skipped, `check` exits `2` (`all_inputs_skipped`) unless `--allow-empty` lets evaluation continue. This flag does not waive security-relevant skips.
- **Untrusted in-tree `acg.config.json`**: Cannot disable or downgrade `R09*` rules; `r09AllowlistedFiles` and `allowExternalImports` require an explicit out-of-band `--config <path>` from a trusted base branch. Non-security rules (`R01`–`R08`, `R10`–`R14`) remain configurable in-tree unless overridden with a trusted `--config` file.
- **Global redaction and panic safety**: Detected secrets and URL credentials/queries/fragments are redacted across JSON, SARIF, Markdown, pretty output, and `--save`, and a custom panic hook prevents repository content from leaking to `stderr`.
- **Release artifact verification**: Official `v1.0.1` release binaries include `SHA256SUMS` and GitHub build provenance attestations (see [docs/release.md](docs/release.md)).

### Nested discovery

The [nested source walk](src/fs_safe/nested.rs) looks for `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `CLAUDE.local.md`, `.mcp.json`, `opencode.json` and `opencode.jsonc` in source subdirectories, including `docs/`. The shared security scan also collects nested agent directories (`.agents`, `.agent`, `_agents`, `_agent`, `.claude`, `.opencode`). Discovery recognizes these names case-insensitively in ASCII before applying ordinary directory exclusions. Top-level configuration scans and supported local references are separate from this walk.

- At the project root only, the walk excludes `tests/`, `fixtures/`, `examples/` and `agents/`.
- At every depth, it excludes other dot-prefixed directories and the exact names `node_modules`, `target`, `dist`, `build`, `out`, `venv`, `__pycache__`, `vendor`, `logs`, `coverage` and `tmp`. It does not follow ordinary directory symlinks or junctions.
- These exclusions define scope; they do not generate skip entries. `--scan-examples` changes `R09a` severity inside closed Markdown fences, not directory discovery.
- Exceeding depth `32` or `20,000` visited directories produces `max_depth_cap`; unreadable directories produce `unreadable_file`. Links encountered as nested agent directories produce `symlink_skipped`. These skips are security-relevant.

### Static-analysis limitations

The static checks do not establish complete credential coverage or live loader parity. In v1.0.1, command-field interpretation (including `args`/`command`, header/env and URL forms), credential field naming coverage, nested OpenCode reference semantics and user-root link handling across platforms are bounded static models rather than complete upstream coverage. Review those settings separately. A passing check is not evidence that every credential or runtime input was identified.

Nested discovery scans any `.mcp.json` found in scope regardless of its owning tool. In v1.0.1, a foreign Codex plugin file that uses `bearer_token_env_var` can produce an `R09b` false positive because the environment-variable name is treated as a plaintext literal; the narrow fix is deferred until after the v1.0.x line. Exempt a known foreign file with `r09AllowlistedFiles` in a trusted `--config`.

[Large reports](README.md#large-reports) may omit diagnostic details. Read the truncation counts and the process exit code together. The output limit is not a bound on total memory consumed while analyzing the input.

## Out of Scope (Explicit Non-Goals)

- Agent configurations for runtimes not modeled in `v1.0.1` (Cursor `.cursor/`, GitHub Copilot `.github/copilot-instructions.md`, Codex CLI).
- Secrets inside executable source code or shell/Python/JS scripts (pair `acg` with a dedicated source secret scanner such as `gitleaks` or `trufflehog`).
- Live MCP server behavior, remote HTTP(S) instruction fetches, or runtime IDE prompt wrappers.
- Semantic prompt-injection detection beyond advisory static metadata indicators (`R09d`).
