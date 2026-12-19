# Vendored Conformance Data: yaml-test-suite (MIT)

- Upstream: https://github.com/yaml/yaml-test-suite
- Pinned Release Tag: `data-2022-01-17`
- License: MIT (see `LICENSE` in this directory)
- Vendored At: 2026-12-12T20:52:00Z (UTC)
- Contents: 402 test cases (`in.yaml`, plus `in.json`, `error`, `===` where present). Symlink index folders (`name/`, `tags/`) omitted for Windows portability.
- Gate in `acg`: `src/parse/frontmatter/` MUST parse accurately OR return `UnsupportedSubset` (`SKIP`) on every valid case, and MUST NOT silently return a wrong value.
