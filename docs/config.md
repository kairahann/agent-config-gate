# Configuration Reference (`acg.config.json`)

`acg` works with zero configuration by default. You can customize budgets, rule severities, or opt-in policy literals via an explicit out-of-band `--config <path>` (trusted) or an in-tree `acg.config.json` at the project root (untrusted for security-sensitive options).

## Precedence & Merging

- **No file merging:** When `--config <path>` is passed, it completely replaces any in-tree `acg.config.json` (the in-tree file is not read).
- **Defaults:** Omitted keys keep their built-in defaults. Provided arrays (such as `r06RareKeywords`) replace the default array rather than appending.
- **CLI overrides:** Explicit CLI flags (`--max-active-bytes`, `--max-skill-fm-bytes`) override values from either config file.

## Trust Boundaries (In-Tree vs. `--config`)

| Setting | In-tree `acg.config.json` | Explicit `--config <path>` |
|---|---|---|
| `budgets.*`, `r06RareKeywords`, `r07CrossRuntimeLiterals`, `r14ForbiddenLiterals`, `r14CaseSensitive` | Honored | Honored |
| `rules.disabled` / `rules.severityOverrides` (non-`R09` rules) | Honored | Honored |
| Disable or downgrade `R09` / `R09a` / `R09b` / `R09c` / `R09d` | **Rejected (`exit 2`)** | **Rejected (`exit 2`)** |
| `r09AllowlistedFiles` | **Ignored**; warns only for a non-empty list | Honored |
| `allowExternalImports` | **Ignored**; warns only for `allowExternalImports: true` | Honored |

The defaults `[]` and `false` do not trigger the non-suppressible `R09` warning. Each active setting above produces its own warning in an in-tree file.

> **CI Recommendation:** For untrusted pull requests, fetch and read `acg.config.json` from your protected base branch (for example, `git fetch --depth=1 origin "${GITHUB_BASE_REF}" && git show "origin/${GITHUB_BASE_REF}:acg.config.json" > /tmp/base-acg.config.json`) and pass `--config /tmp/base-acg.config.json` so a PR cannot disable non-security rules (`R08`, `R10`, `R12a`, etc.) in its own branch.

---

## Schema (`configVersion: "1.0"`)

`acg.config.json` is parsed as strict RFC 8259 JSON (no comments, no trailing commas, no duplicate keys). Unknown keys fail closed with `exit 2`.

Minimal valid example (keeps all built-in defaults except `budgets.maxActiveBytes`):

```json
{
  "configVersion": "1.0",
  "budgets": {
    "maxActiveBytes": 10000
  }
}
```

Full schema showing all built-in defaults:

```json
{
  "configVersion": "1.0",
  "budgets": {
    "maxActiveBytes": 7500,
    "maxSkillFmBytes": 220,
    "maxSkillBodyPreloadBytes": 24000,
    "maxSkillBodyHardBytes": 46080,
    "maxSkillBodyHardLines": 800,
    "maxActiveMcpServers": 8,
    "maxMcpEstTokens": 12000,
    "r13WarnBullets": 120,
    "r13InfoBullets": 60
  },
  "rules": {
    "disabled": [],
    "severityOverrides": {}
  },
  "r06RareKeywords": ["docx", "pdf", "pptx", "xlsx", "terraform", "kubernetes", "migration", "billing"],
  "r07CrossRuntimeLiterals": [],
  "r09AllowlistedFiles": [],
  "r14ForbiddenLiterals": [],
  "r14CaseSensitive": false,
  "allowExternalImports": false
}
```

Common override examples (optional): `"disabled": ["R13a"]` disables only the bullet-density check while keeping `R13b` active; `"severityOverrides": { "R01": "error", "R09d": "error" }` escalates budget overages and static metadata warnings to errors. Raising `R09d` severity does not add semantic prompt-injection analysis.

### Top-Level Fields

- **`configVersion`** *(required, string)*: Must be `"1.0"`.
- **`budgets`** *(optional, object)*:
  - `maxActiveBytes` *(integer > 0, default `7500`)*: `R01` modeled startup prefix budget in bytes (overridable via `--max-active-bytes`).
  - `maxSkillFmBytes` *(integer >= 0, default `220`)*: `R06` advertised skill frontmatter budget in bytes (overridable via `--max-skill-fm-bytes`).
  - `maxSkillBodyPreloadBytes` *(integer >= 0, default `24000`)*: `R12c` skill body preload warning threshold.
  - `maxSkillBodyHardBytes` *(integer >= 0, default `46080`)*: `R12c` single-read byte ceiling (45 KiB).
  - `maxSkillBodyHardLines` *(integer >= 0, default `800`)*: `R12c` single-read line ceiling.
  - `maxActiveMcpServers` *(integer >= 0, default `8`)*: `R04` active MCP server count warning threshold.
  - `maxMcpEstTokens` *(integer >= 0, default `12000`)*: `R04` estimated non-deferred MCP schema token threshold.
  - `r13InfoBullets` *(integer >= 0, default `60`)*: `R13a` advisory bullet-count `info` threshold.
  - `r13WarnBullets` *(integer >= 0, default `120`)*: `R13a` advisory bullet-count `warn` threshold.
- **`rules`** *(optional, object)*:
  - `disabled` *(string[], default `[]`)*: Parent or sub-rule IDs (`R01`–`R07`, `R08`/`R08a`/`R08b`, `R10`, `R11`, `R12`/`R12a`/`R12b`/`R12c`, `R13`/`R13a`/`R13b`, `R14`) to disable. Disabling a parent ID disables its sub-rules. Including any `R09*` ID exits `2`.
  - `severityOverrides` *(map of rule ID -> `"error" | "warn" | "info"`, default `{}`)*: Overrides finding severity (accepts parent and sub-rule IDs). `R09*` rules may only be escalated (for example, `"R09d": "error"`), never lowered below their floor.
- **`r06RareKeywords`** *(string[])*: Keyword tokens that trigger `R06` manual-gating suggestions on advertised skills (replaces default list when specified).
- **`r07CrossRuntimeLiterals`** *(string[], default `[]`)*: Additional custom literals flagged by `R07` cross-runtime leak checks.
- **`r09AllowlistedFiles`** *(string[], default `[]`, trusted `--config` only)*: Project-relative, `/`-separated file paths (backslashes are normalized to `/` on Windows) exempt from `R09a`–`R09d` findings (for example, verified synthetic fixtures).
- **`r14ForbiddenLiterals`** *(string[], default `[]`)*: Opt-in repository-specific forbidden literals matched on scalar word boundaries (must be non-empty and unique).
- **`r14CaseSensitive`** *(bool, default `false`)*: Enables case-sensitive matching for `r14ForbiddenLiterals`.
- **`allowExternalImports`** *(bool, default `false`, trusted `--config` only)*: Allows local `@import` / `@[label](path)` / manifest / OpenCode `instructions[]` targets outside `--project` or `--root`.
