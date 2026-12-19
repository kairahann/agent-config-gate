# Vendored Conformance Data: JSONTestSuite (MIT)

- Upstream: https://github.com/nst/JSONTestSuite
- Snapshot Provenance: `master` (`test_parsing/` 318 files + `LICENSE` only)
- Vendored Tree SHA256 (`test_parsing/`, sorted `name\nfile_sha256\n` digest): `52e016fc288475030514764da9cef8f6c2f6b23b4db4da2ed5975d0b18dfd9f8`
- License: MIT (see `LICENSE` in this directory)
- Vendored At: 2026-12-12T20:55:00Z (UTC)
- Gate in `acg`: `src/parse/json.rs` MUST accept all `y_*` cases, reject all `n_*` cases, and explicitly document each `i_*` policy choice plus deliberate `acg` invariants (duplicate object key rejection, lone surrogate rejection, nesting depth <= 128).
