# References, Threshold Provenance & Calibration

Every rule threshold and rationale in `acg` is classified into one of three explicit categories so configurable heuristics are never misattributed to academic papers or runtime internals:

- **`paper-derived`**: Grounded in peer-reviewed or preprint empirical measurements (cited below with pinned arXiv/venue identifiers).
- **`runtime-documented`**: Based on runtime documentation for the `2026.12` adapter profiles. The [source register](#runtime-source-register) distinguishes recorded checks from current documentation and model choices.
- **`policy-default`**: Configurable heuristic default in `acg.config.json` (tunable per repository).

---

## 1. Threshold & Rule Provenance Table

| Rule / Setting | Default Value | Provenance | Basis & Scope Boundary |
|---|---|---|---|
| `R01` `budgets.maxActiveBytes` | `7,500 B` (default severity `warn`) | **`policy-default`** | Grounded directionally by `arXiv:2602.11988v3` (>20% inference cost overhead) and `arXiv:2606.15828` (Context Bloat in 42% of repos). See [calibration](#32-empirical-r01-modeledprefixbytes-distribution-n--60-clean-repos) for the distinction between severity and the gate threshold. |
| `R01` Antigravity rule demotion | `20,000` tokens (`> 80,000 B` `bytes/4` proxy) | **`runtime-documented`** (20k cap) + **`policy-default`** (`bytes/4` proxy) | Installed Antigravity rules specification (`defaultRulesBudget`: rules exceeding 20k tokens demote to path pointers). Because exact runtime tokenization is internal, `acg` applies a deterministic `bytes / 4` proxy and marks `completeness: "incomplete"`. |
| `R02` Minimum duplicate line length | `25 B` normalized | **`policy-default`** | Skips short boilerplate, code fences, 4-space indented code, inline-code lines, and Markdown table separators. Separates `prefix` vs `on_demand` deduplicated byte savings. |
| `R03` Same-layer duplicate skill ID | Exact match (`error`) | **`runtime-documented`** | Duplicate skill identifiers within one layer create ambiguous invocation; cross-layer shadowing (`info`) and OpenCode cross-tool mirrors (`info`) are separated. |
| `R03` Advertised skill trigger overlap | Token Jaccard `>= 0.5` (`>= 4` tokens) | **`policy-default`** | Runs strictly on advertised skills using exact sorted interned lowercase ASCII tokens. |
| `R04` Active MCP server / token caps | `8` servers / `12,000` est. non-deferred tokens | **`policy-default`** | Motivated by `arXiv:2505.03275` (RAG-MCP schema bloat) and `arXiv:2602.14878` (tool description quality). Honors deferred/Code-Mode/ToolSearch defaults and never advises blindly shrinking descriptions. |
| `R05` Escaping `..`, missing `references/` & `/slash` | Path boundary check | **`runtime-documented`** | In-project relative `..` links are permitted; escaping `--project`/`--root` or missing `references/` targets emit `error`. |
| `R06` `budgets.maxSkillFmBytes` & rare keywords | `220 B` + 8 keywords | **`policy-default`** | Indirectly motivated by `arXiv:2602.05892` (ContextBench recall-over-precision divergence); suggests runtime-specific manual gating. |
| `R08a` Antigravity rule `trigger` enum | `{always_on, model_decision, glob, manual}` | **`runtime-documented`** | Verified against installed Antigravity rule documentation (2026-12-14); missing or invalid `trigger` causes silent discard (`error`). |
| `R09a` Provider secret byte validators | 13 prefixes / 14 formats (incl. `ghs_` legacy 36-char and 3-part dot-delimited installation tokens) | **`paper-derived`** + vendor formats | Motivated by `arXiv:2604.03070` and `arXiv:2307.00714` (avoiding noisy generic Shannon entropy). Scope strictly limited to static config/Markdown files (not executable scripts). |
| `R09c` BiDi, Unicode Tags & Joiners | UTS #55 + UTS #51 | **`paper-derived`** + Unicode standard | Grounded in `arXiv:2111.00169` (Trojan Source) and Unicode UTS #55 / UTS #51 (exempts well-formed emoji flag tag sequences `U+1F3F4..U+E007F`). |
| `R09d` Static skill metadata injection phrases | Fixed indicator list (`warn` by default; can be raised to `error`) | **`paper-derived`** | Seeded from `arXiv:2602.06547` and `arXiv:2508.14925`; strictly advisory with explicit non-completeness notice. |
| `R10` Claude `@import` recursion limit | `4` hops | **`runtime-documented`** | Verified against `code.claude.com/docs/en/memory`. |
| `R12a` Antigravity rule truncation cap | `24,000 B` raw bytes after includes (`error`) | **`runtime-documented`** | Verified against installed Antigravity rule documentation (2026-12-14; silent line truncation past 24,000 raw bytes). |
| `R12b` Claude skill listing cap | `1,536` characters (`skillListingMaxDescChars`) | **`runtime-documented`** | For advertised skills, `acg` sums Unicode scalar counts for `description` and `when_to_use`; `settings.json` can override the limit. |
| `R12c` Skill body preload / hard read ceiling | `24,000 B` preload; `46,080 B` (45 KiB) before `800 lines` | **`runtime-documented`** (Antigravity) / **`policy-default`** (Claude, OpenCode) | Antigravity `read_file` caps reads at `46,080 B` / `800 lines`; progressive disclosure supported by `arXiv:2602.12670` (SkillsBench). |
| `R13a` Advisory constraint density proxy | `> 60` `info`, `> 120` `warn` by default; can be raised to `error` | **`policy-default`** | Directionally motivated by `arXiv:2507.11538` (IFScale) and Findings of EMNLP 2025 (ManyIFEval). |
| Claude `MEMORY.md` auto-memory cap | `200 lines` or `25,600 B` (25 KiB) | **`runtime-documented`** | The vendor says `25KB`; `25,600 B` is the adapter's interpretation. |

### Runtime source register

`2026.12` identifies the static profile, not a vendor release. Previous checks come from the project record. Live checks below refer to documentation retrieved on the stated date, not execution of an installed runtime. For mutable web pages, the revision is the SHA-256 of the retrieved response body (Markdown for Claude, HTML for OpenCode). These fingerprints identify the observed text, not permanent archived copies.

| Claim | Source | Revision | Checked | Scope |
|---|---|---|---|---|
| `R08a`, `R12a` | Installed Antigravity rules documentation | Build not recorded | Previous: 2026-12-14 | Four trigger values and the 24,000 raw-byte rule limit after includes. No live recheck. |
| `R01` demotion | Installed Antigravity rules specification, `defaultRulesBudget` | Build not recorded | Date not recorded | 20,000 tokens; the byte proxy is local policy. |
| `R12c` | Antigravity skill preload and `read_file` limits in the project record | Build not recorded | Date not recorded | 24,000 B preload and 46,080 B / 800 lines per read. No independent check here. |
| Claude `R10`, auto memory | [Memory](https://code.claude.com/docs/en/memory.md) | `1457d50e5c2a85947fc1ec90610b2c807e4383f1cd953685959a32e567f0925a` | Live: 2026-12-15 | Four import hops; first 200 lines or 25KB. The profile's conditional `AGENTS.md` fallback is an adapter choice. |
| Claude `R12b` | [Skills](https://code.claude.com/docs/en/skills.md) | `ff6a17a53790c00533cbe9c810123231e1a4e65e57a62cfa68960f98d9895c85` | Live: 2026-12-15 | Combined `description` and `when_to_use` listing, 1,536 characters by default, configurable via `skillListingMaxDescChars`. |
| OpenCode instructions | [Instructions](https://opencode.ai/docs/instructions/) | `2d21d3e5b8aefa11c9087d7f565d8e063a95535e37e39991092f5a2fa4cedca8` | Live: 2026-12-15 | `CLAUDE.md` fallback when `AGENTS.md` is absent; instructions accept files, globs and URLs. `acg` does not fetch URLs. |
| OpenCode global rules | [Rules](https://opencode.ai/docs/rules/) | `2d21d3e5b8aefa11c9087d7f565d8e063a95535e37e39991092f5a2fa4cedca8` | Live: 2026-12-17 | Global `~/.config/opencode/AGENTS.md` with `~/.claude/CLAUDE.md` fallback when absent; the `OPENCODE_DISABLE_CLAUDE_CODE_PROMPT` opt-out is not modeled. |
| OpenCode skill listing | [Skills](https://opencode.ai/docs/skills/) | `51b94ee7ea84880d1b15234f5702a4a902c8c1f56b9277e1d074166f0eb3203a` | Live: 2026-12-15 | `opencode/autoinvoke: false` hides a skill from the advertised list; explicit loading is separate. |

The register covers only the named claims. In particular, the `R03` collision and `R05` path decisions are static checks; their severities do not predict a vendor runtime's response. The Antigravity `disable-model-invocation` behavior described in [methodology](methodology.md#2-manual-only-gating-across-runtimes) is likewise a local profile model, not a versioned vendor claim.

---

## 2. Pinned Academic & Standards References

1. **Gloaguen et al. (ETH Zurich)**, *Evaluating AGENTS.md*, `arXiv:2602.11988v3` (Sep 2026; SWE-bench Lite & CTXbench). Context files increased inference cost by >20% (`+20%`/`+23%`); developer-written files outperformed LLM-generated files by 7% (`p = 0.038`).
2. **dos Santos et al.**, *Configuration Smells in AGENTS.md Files*, `arXiv:2606.15828v1` (SCAM 2026). Six smells across 100 repositories (Lint Leakage 62%, Context Bloat 42% at 200-line threshold, Skill Leakage 35%; LLM contradiction detection 57% precision).
3. **Chatlatanagulchai et al.**, *Agent READMEs*, [arXiv:2511.12884v2](https://arxiv.org/abs/2511.12884v2) (Aug 2026). Of 2,303 context files across 1,925 repositories, 14.8% document security practices.
4. **Du et al.**, *Context Length Alone Hurts LLM Performance Despite Perfect Retrieval*, `arXiv:2510.05381v1` (Oct 2025) & **Chroma Research**, *Context Rot* (`https://research.trychroma.com/context-rot`, Jul 2025).
5. **Jaroslawicz et al.**, *How Many Instructions Can LLMs Follow at Once? (IFScale)*, `arXiv:2507.11538v1` (Jul 2025) & **Harada et al.**, *When Instructions Multiply (ManyIFEval)*, Findings of EMNLP 2025 (`https://aclanthology.org/2025.findings-emnlp.896/`).
6. **Li et al.**, *SkillsBench*, [arXiv:2602.12670v4](https://arxiv.org/abs/2602.12670v4) (Jun 2026). The benchmark contains 87 tasks. Curated skills raised the average pass rate from 33.9% to 50.5% (+16.6 percentage points).
7. **Li et al.**, *ContextBench*, `arXiv:2602.05892v1` (Feb 2026). Explored vs used context recall-over-precision gap across 1,136 tasks.
8. **Lulla et al.**, *On the Impact of AGENTS.md Files on Efficiency*, `arXiv:2601.20404v1` (Jan 2026). Observational sample (10 repos / 124 PRs) associating `AGENTS.md` presence with `-28.64%` median runtime and `-16.58%` output tokens.
9. **Gan & Sun**, *RAG-MCP*, `arXiv:2505.03275v1` (May 2025) & **Hasan et al.**, *MCP Tool Descriptions Are Smelly*, `arXiv:2602.14878v1` (Feb 2026).
10. **Chen et al.**, *How Your Credentials Are Leaked by LLM Agent Skills: An Empirical Study*, [arXiv:2604.03070v2](https://arxiv.org/abs/2604.03070v2) (Jun 2026; accepted to ASE 2026) & **Basak et al.**, *Software Secrets Reporting*, `arXiv:2307.00714v1` (ESEM 2023).
11. **Boucher & Anderson**, *Trojan Source: Invisible Vulnerabilities*, `arXiv:2111.00169v2` (USENIX Security 2023) + **Unicode UTS #55** (Unicode Source Code Handling) & **Unicode UTS #51** (Unicode Emoji).
12. **Greshake et al.**, *Indirect Prompt Injection*, `arXiv:2302.12173v2` (2023); **Liu et al.**, *Malicious Agent Skills*, `arXiv:2602.06547v1` (USENIX Security 2026); **Saha et al.**, *Under the Hood of SKILL.md*, `arXiv:2605.11418v1` (2026); **Wang et al.**, *MCPTox*, `arXiv:2508.14925v1` (2025); **Yang et al.**, *MCPSecBench*, `arXiv:2508.13220v1` (2025).
13. **Aho & Corasick**, *Efficient String Matching: An Aid to Bibliographic Search*, CACM 18(6), 1975.
14. **Brown, Cai & DasGupta**, *Interval Estimation for a Binomial Proportion*, Statistical Science 16(2), 2001 (Wilson score intervals).
15. **Sadowski et al. (Google)**, *Lessons from Building Static Analysis Tools at Google*, CACM 61(4), 2018; **Petrović et al. (Google)**, *Practical Mutation Testing at Scale*, IEEE TSE 2021.
16. **Conformance Suites (MIT-licensed, vendored)**: `nst/JSONTestSuite` (`318` parsing tests: `93` `y_` ok + `2` deliberate duplicate-key rejections = `95` `y_`, `188` `n_` rejected [`12` invalid UTF-8 + `176` parser], `35` `i_` [`10` numbers ok + `10` UTF-8 lone surrogates `LoneSurrogate` + `1` depth cap + `1` BOM + `13` invalid UTF-8]) and `yaml/yaml-test-suite` (`data-2022-01-17`, `402` tests: `27` exact matches, `281` `UnsupportedSubset`, `0` valid `Malformed`, `94` error cases rejected).

---

## 3. Empirical Calibration & Regression Evaluation Record (`v1.0.0`)

### 3.1 SHA256-Locked Regression Corpus (`tests/corpus/test/`, exact `308/308` files)
- **Protocol deviation**: This set changed during development. On 2026-12-13, `tests/corpus/test/labeled/lbl_008_cl_r12b_desc/manifest.json` was updated to accept co-occurring `R06 + R12b`. On 2026-12-14, three `R09a` fixtures gained `[[ACG_SPLIT]]` markers that `tests/common/mod.rs` removes in temporary copies. The manifest was regenerated after those changes.
- `FREEZE-SHA256.json` checks the file set and contents of all 308 files. Separate regression tests check expected results on 60 clean and 15 labeled synthetic repositories. These figures do not estimate field accuracy.
- **Clean synthetic repositories (`N = 60`, 20 Antigravity + 20 Claude Code + 20 OpenCode)**:
  - Primary repository-level gate: **`0 / 60`** FP (`FPR = 0.0000`, exact one-sided Clopper-Pearson 95% upper bound = **`0.048703 <= 0.05`**).
  - Non-independent unit indicator (`file x 14 rules`): `0 / 2,912` (`FPR = 0.000000`, Clopper-Pearson 95% upper bound = `0.001028`, shown only as a secondary non-independent indicator because rules within a file share inputs).
- **Labeled regression cases (`15 / 15` manifests pass)**:
  - The 15 cases contain 15 expected finding groups: 13 have one each, `lbl_008_cl_r12b_desc` expects both `R06` and `R12b`, and `lbl_012_oc_remote_skip` expects a skip without findings.
  - Each `expectedFindings` entry counts as one TP if at least `minCount` active findings match the rule, severity and expected file; otherwise it counts as one FN. Each unexpected active finding counts as one FP.
  - The harness checks file existence and a valid 1-based range, not exact line and column coordinates. For the collision in `lbl_013_oc_r03_same_layer`, either of the two conflicting files is accepted.
  - Recall: **`1.0000`** (`15 TP`, `0 FN`); precision: **`1.0000`** (`15 TP`, `0 FP`). Both Wilson 95% intervals are `[0.7961, 1.0000]` for these counts.

### 3.2 Empirical `R01` `modeledPrefixBytes` Distribution (`N = 60` Clean Repos)
- `min`: `437 B` | `p50`: `458 B` | `p75`: `469 B` | `p90`: `482 B` | `p95`: `522 B` | `max`: `554 B`.
- These synthetic fixtures model lean single-service repositories. The `7,500 B` threshold is a policy default, not a calibrated field limit. `R01` defaults to `warn`, so that finding alone passes `check --fail-on error`. Setting `rules.severityOverrides.R01` to `error` changes the finding's severity. `--fail-on warn` instead blocks on all warnings without relabeling them.

### 3.3 Offline Model-vs-Runtime Accuracy Note
- `acg` computes `modeledPrefixBytes` from LF-normalized static files per adapter profile. `rawFileBytes` counts original bytes. Live token counts can include runtime wrappers and use model-specific tokenization instead of `bytes / 4`.
- Read both `unmeasuredSources` and `skips`. For example, remote OpenCode instructions appear as `incomplete_remote_instructions` in the skip list. A modeled limit can also mark the report incomplete without a skip.

### 3.4 Scale Benchmark Measurement (`tests/scale_bench_tests.rs`, `--release`, 200 skills + 86 KB `AGENTS.md` + 8-deep includes + 8 MCP)
- **Measured in Windows Sandbox (`--release`, 2026-12-14)**: `cold = 170.15 ms`, 10-run `warm_median = 177.31 ms` (`min = 170.17 ms`, `max = 178.01 ms`) with fresh security-union directory walks enabled (`WalkCache::disable_subtree_reuse`) and per-directory symlink re-stat.
- **Same-run phase breakdown (`run_engine_timed`)**: `ir` discovery + TOCTOU-checked `fs_safe` reads = `164.17 ms`; in-memory `rules + budget + redact` = `9.37 ms`; `json` serialization = `0.04 ms` (`in_memory_total = 9.41 ms`).
- **Historical binary size** (`x86_64-pc-windows-msvc`, `--release`, 2026-12-14): `1,033,216 B` (~1,009 KiB). This sample predates the switch from `opt-level = "z"` to `"s"`.
- **Regression gates**: Release checks require `< 50 ms` in memory and a 10-run warm median `< 1000 ms` by default. `ACG_BENCH_MAX_MS` overrides only the warm median limit. Cold time is reported separately.
