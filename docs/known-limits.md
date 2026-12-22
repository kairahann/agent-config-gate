# Known Limits

`acg` is a static, offline gate. It reports what it cannot read or prove instead of guessing.

## Out-of-Scope Files and Runtimes

- Source code, shell scripts, Python/JavaScript files, and git history are not scanned. Pair `acg` with `gitleaks` or `trufflehog`, plus `CodeQL` or `semgrep`.
- Nested discovery (`src/fs_safe/nested.rs`) never walks `.github/workflows/` or `.vscode/`. Top-level rules still read `.vscode/mcp.json` for GitHub Copilot and `.github/copilot-instructions.md` / `.github/instructions/**/*.instructions.md`.
- At the project root only, nested discovery skips `tests/`, `fixtures/`, `examples/`, and `agents/`.
- At every depth, nested discovery skips other dot-prefixed directories and `node_modules`, `target`, `dist`, `build`, `out`, `venv`, `__pycache__`, `vendor`, `logs`, `coverage`, and `tmp`.
- Codex CLI is not modeled and emits `unsupported_runtime_detected:codex` under `--runtime auto`.
- Remote HTTP(S) instruction URLs and live MCP servers are never fetched or executed. Remote OpenCode instructions appear as `incomplete_remote_instructions`.

## Static Model vs. Live Runtime

- `modeledPrefixBytes` counts LF-normalized static files for the active `--runtime-profile`. Live runtimes add prompt wrappers and use model-specific tokenizers.
- `proxy tok` uses `bytes / 4` instead of a provider tokenizer.
- Runtime profiles reflect checks recorded in `docs/references.md`. They are not versioned vendor guarantees.
- **R09d** checks fixed phrases in metadata. It cannot read intent or detect semantic prompt injection.
- Passing `acg check` proves no modeled rule or security-relevant skip fired on files in scope. It does not prove a config is free of credentials or safe at runtime.

## Bounded Parsers and Fail-Closed Skips

- **R09b**, **R09e**, and **R09f** use bounded static models for command arguments, shell wrappers, URLs, `.env` lines, and wildcard permissions. Review critical hooks and MCP configs manually.
- Conservative **R09b** key matching can flag non-secret fields named `envKey`, `sourceKey`, or `key` (see `docs/field-audit.md`). Exempt safe files with `r09AllowlistedFiles` in a trusted `--config`.
- Claude `@import` missing-file checks (`R10`) treat a non-existent single-slash extensionless `@scope/pkg` token without an existing parent directory (such as an npm scoped package name) as a prose mention rather than a broken import; any existing local file at that path is still expanded and `R09`-scanned.
- Frontmatter uses a strict YAML subset. Files outside that subset (including some Cursor `.mdc` files) emit `unsupported_frontmatter_syntax`.
- Nested discovery caps depth at `32` and visited directories at `20000`, emitting `max_depth_cap` when exceeded.
- All `16` `securityRelevant: true` skip codes in `src/model.rs` fail `acg check` closed with exit **1** regardless of `--skip-policy`. If every discovered input is skipped, `acg check` exits **2** (`all_inputs_skipped`) unless `--allow-empty` is passed.

## Truncation and Memory

- Diagnostic lists are bounded. Check `reportTruncated` alongside the exit code. Decisions use the full scan.
- Output past the byte cap exits **2** (`report_too_large`). No partial snapshot is written.
- Truncated snapshots are rejected as `--compare` baselines.
- The output cap limits serialized bytes, not memory consumed while parsing input.

## Binary Signing on macOS

- Release binaries for `aarch64-apple-darwin` and `x86_64-apple-darwin` are unsigned and not notarized. Verify `gh attestation verify` and `SHA256SUMS` before clearing quarantine (see `docs/release.md`).
