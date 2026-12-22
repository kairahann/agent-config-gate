# Contributing to Agent Config Gate (`acg`)

Thank you for contributing to `acg`.

## Build invariants

Every pull request must preserve these repository invariants:

- Zero runtime dependencies (`Cargo.lock` contains only `agent-config-gate`).
- Offline-only execution (no network calls, no telemetry, no writing outside `--save` / `--out-*`).
- Zero `unsafe` code (`#![forbid(unsafe_code)]`).
- Minimum Supported Rust Version (MSRV): `1.75`.
- LF line endings only (no CRLF or UTF-8 BOM).
- Never modify `tests/corpus/test/` (the frozen evaluation corpus).

## Local checks

```sh
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo test --offline --locked
cargo test --release --offline --locked --test scale_bench_tests
python3 .github/scripts/verify_frozen.py
```

## Reporting false positives

Use the False Positive issue template under `.github/ISSUE_TEMPLATE/false-positive.yml`.
Never paste real credentials, private URLs, or personal data in issues or test fixtures.
Always replace secrets with clearly synthetic values.

## Security vulnerabilities

See `SECURITY.md` for private security reporting instructions.
