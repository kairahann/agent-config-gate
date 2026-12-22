# GitHub Action Guide (`kairahann/agent-config-gate@v1`)

`action.yml` is a Composite Action with no custom Node bundle. It requires Bash, `curl`, and `gh >= 2.49` (pre-installed on GitHub-hosted runners) to download the official release binary, verify both `gh attestation verify` and the exact `SHA256SUMS` entry, run `acg check`, and write a Markdown report (with optional PR Budget Diff) to `GITHUB_STEP_SUMMARY`. `python3` or `python` is required for the four numeric outputs (`prefix-bytes`, `prefix-delta-bytes`, `findings-added`, `findings-removed`) and `comment: 'true'`. Setting `upload-sarif: 'true'` delegates to the SHA-pinned `github/codeql-action/upload-sarif@v4` (same-repo PRs) and `actions/upload-artifact@v7.0.2` (fork PRs).

## Quick Start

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
      - uses: kairahann/agent-config-gate@v1
```

## PR Budget Diffs (`compare-base: true`)

No external bot server is needed: `acg` already implements `--save`, `--compare`, and `--format markdown`.

When `compare-base: true` is set on a `pull_request` event, the action:

1. Checks out the PR's base ref (`origin/${GITHUB_BASE_REF}`) in a temporary detached `git worktree` (never touching your workspace). Passing `fetch-depth: 0` to `actions/checkout` avoids an extra network fetch; on shallow checkouts, `action.yml` falls back to a depth-1 `git fetch` of `origin/${GITHUB_BASE_REF}`.
2. Runs `acg scan --format json --save <tmp>/acg-base.json` on the base branch using the same runtime, scope, and policy flags.
3. Runs a single-pass `acg check --compare <tmp>/acg-base.json --format pretty --color never --save <tmp>/acg-report.json --out-markdown <md_dir>/acg-report.md` (adding `--out-sarif <tmp>/acg-sarif.out` only when `sarif-file` is non-empty) on the PR head, falling back to multi-call mode automatically when `binary-path` points to a `v1.0.0` binary.
4. Appends the **Baseline Diff** table to `GITHUB_STEP_SUMMARY` (works on fork PRs without extra write permissions).

### Option A: Zero-permission Step Summary (recommended, fork-safe)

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
          compare-base: 'true'
```

### Option B: Sticky PR Comment (same-repo PRs)

Add `pull-requests: write` and set `comment: 'true'`. The action updates a single comment authored strictly by `github-actions[bot]` whose body starts with `<!-- agent-config-gate-pr-comment -->` for `runtime: auto`, or `<!-- agent-config-gate-pr-comment:<runtime> -->` for explicit runtimes (`detected`, `antigravity`, `claude`, `opencode`, `cursor`, `copilot`), instead of spamming new comments. Custom GitHub App tokens with a different bot login post a new comment rather than editing `github-actions[bot]` comments. Fork PRs automatically skip the comment step and still get the Step Summary.

```yaml
permissions:
  contents: read
  actions: read
  pull-requests: write

steps:
  - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0
    with:
      fetch-depth: 0
  - uses: kairahann/agent-config-gate@v1
    with:
      compare-base: 'true'
      comment: 'true'
```

### Example Diff Output

```markdown
### Baseline Diff

| Field | Delta / Value |
|---|---:|
| Baseline File | acg-base.json (v1.0) |
| Modeled Prefix Delta | +1840 B |
| Daily Proxy Tokens Delta | +36800 tok/day |
| Findings Added / Removed / Persisted | +1 / -0 / 2 |
```

> If the base snapshot is truncated (`reportTruncated`), the base ref cannot be fetched, or the project directory did not exist on the base branch, the action emits a workflow warning and runs the normal PR-head gate without failing on the missing diff.

## SARIF Code Scanning

Add `security-events: write` and enable `upload-sarif: 'true'`. Same-repo PRs upload to GitHub Code Scanning under `category: acg-<runtime>`; fork PRs automatically upload the `acg-sarif-<runtime>` workflow artifact instead.

> On private repositories, GitHub Code Scanning requires GitHub Code Security. Without it, `upload-sarif: 'true'` fails at the upload step even when `acg check` passes; keep `upload-sarif: 'false'` or use `upload-sarif: ${{ !github.event.repository.private }}`.

```yaml
permissions:
  contents: read
  actions: read
  security-events: write

steps:
  - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0
    with:
      fetch-depth: 0
  - uses: kairahann/agent-config-gate@v1
    with:
      upload-sarif: 'true'
      compare-base: 'true'
```

## Multi-Runtime Repositories

### Option 1: Single-Job Auto-Detection (`runtime: detected`, recommended)

Use `runtime: detected` to evaluate every modeled runtime detected in the repository in a single job. SARIF output emits one run per detected runtime plus a single deduplicated `acg/security` run for `R09*` findings:

```yaml
steps:
  - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0
    with:
      fetch-depth: 0
  - uses: kairahann/agent-config-gate@v1
    with:
      runtime: detected
      compare-base: 'true'
```

### Option 2: Per-Runtime Matrix (advanced)

`--runtime auto` evaluates one profile per run. If you want isolated per-runtime jobs, comments, or Code Scanning categories, run a matrix. Each runtime leg is isolated automatically:

- Code Scanning uses `category: acg-${{ inputs.runtime }}` so matrix uploads do not overwrite each other.
- Fork PRs upload separate `acg-sarif-${{ inputs.runtime }}` workflow artifacts.
- Sticky PR comments (`comment: 'true'`) use per-runtime markers (`<!-- agent-config-gate-pr-comment:<runtime> -->` for non-`auto`, `<!-- agent-config-gate-pr-comment -->` for `auto`) and only update bot-authored comments.

```yaml
strategy:
  fail-fast: false
  matrix:
    runtime: [antigravity, claude, opencode]
steps:
  - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0
    with:
      fetch-depth: 0
  - uses: kairahann/agent-config-gate@v1
    with:
      runtime: ${{ matrix.runtime }}
      compare-base: 'true'
      sarif-file: acg-${{ matrix.runtime }}.sarif
      upload-sarif: 'true'
```

## Trusted Base-Branch Policy (`config`)

For untrusted pull requests, fetch `acg.config.json` from the protected base branch before calling the action and pass its path via `config`:

```yaml
- name: Fetch trusted base policy
  run: |
    git fetch --no-tags --depth=1 origin "refs/heads/${GITHUB_BASE_REF}:refs/remotes/origin/${GITHUB_BASE_REF}"
    git show "origin/${GITHUB_BASE_REF}:acg.config.json" > "${RUNNER_TEMP}/base-acg.config.json"

- uses: kairahann/agent-config-gate@v1
  with:
    config: ${{ runner.temp }}/base-acg.config.json
    compare-base: 'true'
```

On `pull_request` events, if `config` is relative or resolves inside `GITHUB_WORKSPACE`, the action emits a workflow warning because an untrusted PR branch could otherwise alter non-`R09` policy settings.

## Inputs

| Input | Default | Description |
|---|---|---|
| `version` | `v1.1.0` | Release tag to download and verify. |
| `project` | `.` | Project directory to scan. |
| `runtime` | `auto` | `auto`, `detected`, `antigravity`, `claude`, `opencode`, `cursor`, or `copilot`. |
| `runtime-profile` | `''` | Optional runtime profile override. |
| `scope` | `project` | `project`, `effective`, or `user`. |
| `config` | `''` | Trusted out-of-band `acg.config.json` path. |
| `baseline` | `''` | Explicit baseline JSON snapshot path (fails closed if missing, symlinked, or unreadable; mutually exclusive with `compare-base: true`). |
| `fail-on` | `error` | Exit threshold: `error` or `warn`. |
| `fail-on-new` | `false` | Fail only on new or severity-escalated findings vs `baseline` or `compare-base`. |
| `max-prefix-delta-bytes` | `''` | Optional max modeled startup prefix byte growth vs `baseline` or `compare-base`. |
| `skip-policy` | `warn` | Non-security skip policy: `ignore`, `warn`, or `fail`. |
| `scan-examples` | `true` | Raise `R09a` in closed Markdown fences from `warn` to `error`. |
| `no-path-probe` | `true` | Skip `PATH`/`PATHEXT` MCP executable probing. |
| `no-mcp` | `false` | Skip `R04` MCP overhead/probing (`R09` still scans MCP files). |
| `allow-empty` | `false` | Allow 100% skipped inputs without exiting `2`. |
| `sarif-file` | `acg.sarif` | Output path for SARIF 2.1.0 report. |
| `upload-sarif` | `false` | Upload SARIF to Code Scanning (or artifact on fork PRs). |
| `summary` | `true` | Append Markdown report to `GITHUB_STEP_SUMMARY`. |
| `compare-base` | `false` | Compute PR Budget Diff against base branch in a temporary worktree. |
| `comment` | `false` | Post/update one sticky comment on same-repo PRs (`pull-requests: write`). |
| `binary-path` | `''` | Use a pre-installed `acg` binary (skips download and attestation verify). |
| `token` | `${{ github.token }}` | Token for `gh attestation verify` and optional PR comments. |

## Outputs

| Output | Description |
|---|---|
| `exit-code` | Exit code from `acg check` (`0`, `1`, or `2`). |
| `sarif-file` | Generated SARIF report path. |
| `sarif-ready` | `true` when `acg check` exited `0` or `1` and produced a non-empty SARIF file. |
| `report-ready` | `true` when `acg check` exited `0` or `1` (even when `sarif-file` is empty). |
| `markdown-file` | Generated Markdown report path. |
| `prefix-bytes` | Modeled startup prefix bytes on head. |
| `prefix-delta-bytes` | Signed byte delta vs. base when `compare-base` succeeded. |
| `findings-added` | New findings added vs. base. |
| `findings-removed` | Findings removed vs. base. |

## Security Notes

- Every input passed to shell scripts goes through `env:`, never direct `${{ inputs.* }}` interpolation inside `run:`.
- `gh attestation verify` and single-line `SHA256SUMS` verification both fail closed before executing the downloaded binary.
- Third-party actions inside `action.yml` (`upload-sarif` and `upload-artifact`) are pinned to 40-character commit SHAs.
- Sticky PR comment lookup only updates comments authored strictly by `github-actions[bot]` whose body starts with the exact marker (`body.startswith(marker)`), preventing non-bot or unrelated bot commenters from capturing the sticky marker.
- Pin `kairahann/agent-config-gate` to a full commit SHA instead of `@v1` for maximum supply-chain hardening.
