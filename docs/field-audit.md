# 100-Repository Public OSS Field Audit

Deterministic offline field audit for `acg` `v1.1.0` (`83e0f8747263`) across `100` pinned public GitHub repositories with agent config markers for Antigravity, Claude Code, OpenCode, Cursor, GitHub Copilot, and mixed MCP setups. All scans ran externally on Windows `x86_64` via an external local audit harness (not shipped in this repository; `--scope project --no-path-probe`, empty `core.hooksPath`, `core.symlinks=false`). Zero repository code ran.

The frozen `308`-file suite in `tests/corpus/test/` is strictly a CI regression fixture set. It is not used for real-world accuracy, latency, or confidence intervals.

## Summary Comparison (`v1.0.1` -> `v1.1.0`)

| Metric | `v1.0.1` (`33a51b0`) | `v1.1.0` (`auto`) | `v1.1.0` (`detected` SARIF) |
|---|---:|---:|---:|
| Repositories scanned | 100 | 100 | 100 |
| Non-zero raw-input repos | 82 | 90 | — |
| Crashes / `exit 2` | 0 | 0 | 0 |
| `exit 0` / `exit 1` | 90 / 10 | 92 / 8 | 88 / 12 |
| Multi-runtime repos (>= 2 runtime runs + `acg/security`) | — | — | 48 |
| `R09*` leaked outside `acg/security` run | — | — | 0 |
| `R01` findings | 40 | 45 | 74 |
| `R04a` findings | 0 | 3 | 4 |
| `R05` findings | 42 | 43 | 102 |
| `R07` findings | 5 | 10 | 163 |
| `R08a` findings | 0 | 0 | 1 |
| `R09b` findings | 120 | 92 | 92 |
| `R09c` findings | 1 | 1 | 1 |
| `R09e` findings | 0 | 0 | 0 |
| `R09f` findings | 0 | 0 | 0 |
| `R12a` findings | 2 | 2 | 5 |
| `shell_wrapper_hook` skips | 19 | 19 | — |
| `unsupported_frontmatter_syntax` skips | 1 | 15 | — |
| Report truncated | 2 | 2 | — |
| Total wall time (ms) | — | 7201.44 | 7140.12 |
| Latency `p50` / `p95` / `max` (ms) | 32.48 / 236.05 / 1053.22 | 33.86 / 233.41 / 1088.8 | 35.21 / 201.02 / 790.84 |

## Real `modeledPrefixBytes` Distribution (`v1.1.0 --runtime auto`, `N = 90` non-zero raw-input repos)

- `min`: `0 B` | `p50`: `7423.0 B` | `p75`: `18922.5 B` | `p90`: `39112.7 B` | `p95`: `52494.2 B` | `max`: `191875 B`
- Compared with `v1.0.1` (`N = 82`, `p50 = 6848.0 B`, `max = 191875 B`), adding Cursor and GitHub Copilot adapters increased coverage from 82 to 90 repos. The default `R01` `maxActiveBytes` warning threshold (`7,500 B`) sits just above the median (`7423.0 B`).
- `v1.1.0 --runtime detected` SARIF run distribution: `2` runs (1 runtime + `acg/security`) = `52`, `3` runs = `33`, `4` runs = `12`, `5` runs = `3`. Four extra repos exited `1` under `detected` vs `auto` because secondary runtime configs (e.g., Antigravity `R08a`, `R12a`, `R05`) were previously hidden by single-runtime selection.

## Field Triage Notes & Verified Regression Fixes

- **Verified `R09b` false positives removed**: `passRate` metric keys, `package-lock.json` `resolve-uri` keys (-28 FPs, shipped in `v1.1.0`), and canonical doc-example URL `http://user:pass@proxy:8080` in `jwadow/kiro-gateway` `AGENTS.md` (`v1.1.0`, -1 FP vs the initial Markdown URL scanner, bringing `R09b` back to `92`). Anonymized fixtures live under `tests/corpus/field_regressions/` and are tested by `tests/field_regression_tests.rs`.
- **Verified `R04a` true positives (`4` under `detected`)**: `v-fidelusaleksander/ghcertified` (`.mcp.json`, `next-devtools-mcp@latest`), `getsentry/MobileBuildMCP` (`.vscode/mcp.json`, `mobilebuildmcp@latest`), `doggy8088/github-copilot-configs` (`.vscode/mcp.json`, unpinned `mcp-server-time`), and `pr-pm/prpm` (`.mcp.json`, unpinned `@modelcontextprotocol/server-github`).
- **Remaining conservative `R09b` findings (documented tradeoffs)**: `3` of the `8` `auto` `exit 1` repos (`r013`, `r025`, `r179`) are conservative `R09b` precision tradeoffs: template/env-name fields including `envKey` in `JuliusBrussee/caveman` (8x documented on this run; template placeholders also trigger conservative `R09b` checks), `sourceKey` in `nextlevelbuilder/ui-ux-pro-max-skill` (53x), and `key` in `marvkr/better-design` (20x). These are not blindly allowlisted because identically named fields can carry real secrets; exempt verified safe files via trusted `--config` `r09AllowlistedFiles`.
- **`R09e` and `R09f` field hits (`0` on this sample)**: Neither rule fired on the 100-repo sample; positive controls and evasion regressions are covered in `tests/r09e_dangerous_hook_tests.rs` and `tests/r09f_r04a_r09c_security_tests.rs`.
- **`unsupported_frontmatter_syntax` skips (`1` -> `15`)**: Adding Cursor `.mdc` parsing surfaced 14 additional files using frontmatter constructs outside the strict YAML subset; `acg` fails closed with skip reporting rather than guessing.

## Pinned Repository Manifest (100 Repos)

| ID | Repository | SHA | Bucket | Symlinks | `v1.0.1` | `v1.1.0` auto | `v1.1.0` det | Prefix B (auto) |
|---|---|---|---|---:|---:|---:|---:|---:|
| `r002` | `NoeFabris/opencode-antigravity-auth` | `821f824` | opencode | 0 | 0 | 0 | 0 | 6558 |
| `r007` | `DietrichGebert/ponytail` | `c018488` | claude | 0 | 0 | 0 | 1 | 2721 |
| `r009` | `htdt/godogen` | `07eaa1d` | antigravity | 1 | 0 | 0 | 0 | 9 |
| `r013` | `nextlevelbuilder/ui-ux-pro-max-skill` | `379cf5c` | claude | 0 | 1 | 1 | 1 | 13551 |
| `r015` | `Louis-CFM/coucou` | `976f5fb` | antigravity | 0 | 0 | 0 | 0 | 17039 |
| `r017` | `epoko77-ai/im-not-ai` | `2b38e63` | copilot | 1 | 0 | 0 | 0 | 19857 |
| `r018` | `ChromeDevTools/chrome-devtools-mcp` | `a14ac44` | mixed | 0 | 0 | 0 | 0 | 8604 |
| `r019` | `Graphify-Labs/graphify` | `2229fd5` | claude | 0 | 0 | 0 | 0 | 2150 |
| `r022` | `holtwood/awesome-cursorrules-zh` | `3b02777` | cursor | 0 | 0 | 0 | 0 | 4242 |
| `r023` | `heilcheng/awesome-agent-skills` | `e683b1a` | copilot | 0 | 0 | 0 | 0 | 3558 |
| `r024` | `modelcontextprotocol/python-sdk` | `159edd3` | mixed | 0 | 0 | 0 | 0 | 8924 |
| `r025` | `JuliusBrussee/caveman` | `c5fea1e` | claude | 0 | 1 | 1 | 1 | 79657 |
| `r026` | `Galaxy-Dawn/claude-scholar` | `a2d2c5f` | opencode | 0 | 0 | 0 | 0 | 8897 |
| `r027` | `tech-leads-club/agent-skills` | `790fa0e` | antigravity | 1 | 0 | 0 | 1 | 104352 |
| `r031` | `addyosmani/agent-skills` | `6d9652e` | claude | 1 | 0 | 0 | 1 | 11872 |
| `r032` | `michael-denyer/pstack-claude` | `ef14a97` | opencode | 0 | 0 | 0 | 0 | 0 |
| `r034` | `pr-pm/prpm` | `d6b1b17` | cursor | 0 | 1 | 1 | 1 | 38721 |
| `r036` | `apify/apify-mcp-server` | `72a4a00` | mixed | 1 | 0 | 0 | 0 | 844 |
| `r038` | `0xNyk/council-of-high-intelligence` | `92d5ab2` | opencode | 1 | 0 | 0 | 0 | 2617 |
| `r040` | `BlueBirdBack/godot-cursorrules` | `74ef10c` | cursor | 0 | 0 | 0 | 0 | 7708 |
| `r041` | `ericc-ch/copilot-api` | `0ea08fe` | copilot | 0 | 0 | 0 | 0 | 1599 |
| `r043` | `KnowifyLab/Understand-Anything` | `964fd1f` | claude | 0 | 0 | 0 | 0 | 8871 |
| `r044` | `darrenhinde/OpenAgentsControl` | `1ed1dd8` | opencode | 4 | 1 | 0 | 0 | 883 |
| `r045` | `RMvdesi/obsidian-prism` | `19c1e03` | antigravity | 0 | 0 | 0 | 0 | 5248 |
| `r046` | `AIPMAndy/AndySoul` | `6196f9c` | cursor | 0 | 0 | 0 | 0 | 8859 |
| `r047` | `zbirenbaum/copilot.lua` | `7eb6224` | copilot | 0 | 0 | 0 | 0 | 3313 |
| `r048` | `yusufkaraaslan/Skill_Seekers` | `64140df` | mixed | 0 | 0 | 0 | 0 | 22474 |
| `r049` | `rtk-ai/rtk` | `a73d9bb` | claude | 0 | 0 | 0 | 0 | 44946 |
| `r050` | `composio-community/open-claude-cowork` | `52335ef` | opencode | 0 | 0 | 0 | 0 | 448 |
| `r051` | `mcncarl/yichen-skills` | `31d1ae1` | antigravity | 0 | 0 | 0 | 0 | 0 |
| `r052` | `ilang-ai/Imprint` | `b0168f3` | cursor | 0 | 0 | 0 | 0 | 1482 |
| `r053` | `CopilotC-Nvim/CopilotChat.nvim` | `2b7da97` | copilot | 0 | 0 | 0 | 0 | 3758 |
| `r054` | `modelcontextprotocol/typescript-sdk` | `be37b5c` | mixed | 0 | 0 | 0 | 0 | 8057 |
| `r055` | `cathrynlavery/diagram-design` | `95425dd` | claude | 0 | 0 | 0 | 0 | 2867 |
| `r056` | `lennney/stop-that-shit` | `736ac7c` | opencode | 0 | 0 | 0 | 0 | 0 |
| `r058` | `Over9rowth/O9-RD-MAO-Governance` | `bd8839a` | cursor | 0 | 0 | 0 | 0 | 1717 |
| `r059` | `github/squad` | `1c70b12` | copilot | 0 | 0 | 0 | 0 | 19324 |
| `r060` | `mrexodia/ida-pro-mcp` | `127f4da` | mixed | 0 | 0 | 0 | 0 | 4255 |
| `r061` | `blader/humanizer` | `772ddef` | claude | 0 | 0 | 0 | 0 | 3837 |
| `r062` | `samber/cc-skills-golang` | `545e9d9` | opencode | 0 | 0 | 0 | 0 | 73206 |
| `r063` | `AgenticResourceRegistry/AgenticResourceRegistry` | `7143ff4` | antigravity | 0 | 1 | 1 | 1 | 35132 |
| `r064` | `hao-ji-xing/awesome-cursor` | `bf80f87` | cursor | 0 | 0 | 0 | 0 | 0 |
| `r069` | `badrisnarayanan/antigravity-claude-proxy` | `8949260` | antigravity | 0 | 0 | 0 | 0 | 3854 |
| `r070` | `ivangrynenko/cursorrules` | `8f652d2` | cursor | 0 | 0 | 0 | 0 | 7138 |
| `r071` | `kaitranntt/ccs` | `90ca63a` | copilot | 1 | 0 | 0 | 0 | 6011 |
| `r074` | `nickjvandyke/opencode.nvim` | `ba6ba8e` | opencode | 0 | 0 | 0 | 0 | 5119 |
| `r075` | `Nanako0129/sepia` | `c2d7c3d` | antigravity | 2 | 0 | 0 | 0 | 0 |
| `r077` | `FrancyJGLisboa/agent-skills-platform` | `0c6900a` | copilot | 0 | 0 | 0 | 0 | 2174 |
| `r078` | `Agents365-ai/drawio-skill` | `bb6b351` | mixed | 0 | 0 | 0 | 0 | 0 |
| `r079` | `ai-job-search-dev/ai-job-search` | `54c0e22` | claude | 0 | 0 | 0 | 0 | 8902 |
| `r080` | `ljagiello/ctf-skills` | `2454bf2` | opencode | 0 | 0 | 0 | 0 | 0 |
| `r083` | `yigitkonur/cli-continues` | `e486cd2` | copilot | 0 | 1 | 1 | 1 | 9587 |
| `r086` | `gotalab/cc-sdd` | `e2a0c67` | opencode | 0 | 0 | 0 | 0 | 58670 |
| `r091` | `coreyhaines31/marketingskills` | `90606af` | claude | 0 | 0 | 0 | 0 | 14195 |
| `r092` | `aoci-spec/aoci-code` | `78f44e0` | opencode | 0 | 0 | 0 | 0 | 21639 |
| `r093` | `google/mantis` | `2834a5f` | antigravity | 0 | 0 | 0 | 0 | 12050 |
| `r094` | `levifig/rails-instructions` | `06ee708` | cursor | 0 | 0 | 0 | 0 | 36288 |
| `r095` | `borghei/Claude-Skills` | `8af464d` | copilot | 302 | 1 | 1 | 1 | 191875 |
| `r098` | `iFurySt/open-computer-use` | `9cd68cd` | opencode | 0 | 0 | 0 | 0 | 64 |
| `r101` | `JayPokale/Chisle` | `5d0a87b` | copilot | 0 | 0 | 0 | 0 | 2447 |
| `r102` | `devlikeapro/waha` | `985aa2d` | mixed | 1 | 0 | 0 | 0 | 4798 |
| `r103` | `Imbad0202/academic-research-skills` | `8a70cb5` | claude | 0 | 0 | 0 | 0 | 17718 |
| `r104` | `mikeyobrien/ralph-orchestrator` | `a253cd1` | opencode | 2 | 0 | 0 | 0 | 25100 |
| `r110` | `zilliztech/memsearch` | `125f4a4` | opencode | 2 | 0 | 0 | 0 | 12408 |
| `r111` | `yuexps/Antigravity-Hans` | `800167f` | antigravity | 0 | 0 | 0 | 0 | 5641 |
| `r112` | `hudagraph/app-quality` | `675757e` | cursor | 0 | 0 | 0 | 0 | 0 |
| `r113` | `feimacode/open-design-agent-kit` | `04d0972` | copilot | 0 | 0 | 0 | 0 | 1256 |
| `r114` | `EL4CTEO/fast-anything` | `54f0e8d` | mixed | 0 | 0 | 0 | 0 | 9275 |
| `r115` | `obsidianmd/obsidian-skills` | `43d0e1f` | claude | 0 | 0 | 0 | 0 | 0 |
| `r117` | `zyycn/codex-proxy-rs` | `2de4c7e` | antigravity | 0 | 0 | 0 | 0 | 4835 |
| `r119` | `doggy8088/github-copilot-configs` | `d28557f` | copilot | 0 | 0 | 0 | 0 | 3380 |
| `r122` | `amElnagdy/delegate-skills` | `b61f641` | opencode | 0 | 0 | 0 | 0 | 15560 |
| `r124` | `razbakov/ai-secretary` | `d4a0aeb` | cursor | 0 | 0 | 0 | 0 | 13362 |
| `r125` | `data-goblin/power-bi-agentic-development` | `c015c84` | copilot | 0 | 0 | 0 | 0 | 2914 |
| `r126` | `BrowserMCP/mcp` | `5ea4d22` | mixed | 0 | 0 | 0 | 0 | 5537 |
| `r131` | `secfoo-com/secfoo` | `791bddf` | copilot | 0 | 0 | 0 | 0 | 12219 |
| `r133` | `luongnv89/claude-howto` | `c537d31` | claude | 0 | 0 | 0 | 0 | 42708 |
| `r137` | `instructa/ai-prompts` | `a426026` | copilot | 0 | 0 | 0 | 0 | 0 |
| `r139` | `wshobson/agents` | `ec7a90c` | claude | 1 | 0 | 0 | 1 | 41207 |
| `r143` | `v-fidelusaleksander/ghcertified` | `bb8245a` | copilot | 0 | 0 | 0 | 0 | 0 |
| `r144` | `getsentry/MobileBuildMCP` | `2998ac7` | mixed | 0 | 0 | 0 | 0 | 8960 |
| `r145` | `Donchitos/Claude-Code-Game-Studios` | `abc0de7` | claude | 0 | 1 | 0 | 0 | 38880 |
| `r148` | `Zvyan/PromptForge` | `dcaa96d` | cursor | 0 | 0 | 0 | 0 | 1692 |
| `r149` | `sbroenne/mcp-server-excel` | `63db62a` | copilot | 0 | 0 | 0 | 0 | 42350 |
| `r151` | `JCodesMore/ai-website-cloner-template` | `d0aa509` | claude | 0 | 0 | 0 | 0 | 3111 |
| `r152` | `RAIT-09/obsidian-agent-client` | `d089550` | opencode | 2 | 0 | 0 | 0 | 9 |
| `r156` | `bethington/ghidra-mcp` | `19c36f1` | mixed | 0 | 0 | 0 | 0 | 37041 |
| `r158` | `coldteadotai/pr-lens` | `a4ca377` | opencode | 0 | 0 | 0 | 0 | 17 |
| `r164` | `muxy-app/muxy` | `ce3b491` | opencode | 6 | 0 | 0 | 0 | 6038 |
| `r166` | `TheSethRose/DevRules` | `09f53e4` | cursor | 0 | 0 | 0 | 0 | 28170 |
| `r168` | `onehumanbeing/esp32-iphone-agent` | `8989937` | mixed | 0 | 0 | 0 | 0 | 2943 |
| `r169` | `mukul975/Anthropic-Cybersecurity-Skills` | `87435c9` | claude | 0 | 0 | 0 | 0 | 2472 |
| `r171` | `doccker/cc-use-exp` | `64470cb` | antigravity | 0 | 0 | 0 | 0 | 9173 |
| `r173` | `smallmain/vscode-unify-chat-provider` | `af0a3a4` | copilot | 0 | 0 | 0 | 0 | 1782 |
| `r176` | `jhlee0409/omnilogue` | `18249b9` | opencode | 0 | 0 | 0 | 0 | 37137 |
| `r178` | `Kabi10/cursor-rules` | `a1a642e` | cursor | 0 | 0 | 0 | 0 | 3400 |
| `r179` | `marvkr/better-design` | `606e6f7` | copilot | 0 | 1 | 1 | 1 | 345 |
| `r181` | `AgriciDaniel/claude-seo` | `f599db7` | claude | 0 | 0 | 0 | 0 | 21912 |
| `r182` | `jwadow/kiro-gateway` | `a5292ca` | opencode | 0 | 1 | 1 | 1 | 28543 |
| `r188` | `Octane0411/open-vibe-island` | `da67b31` | opencode | 0 | 0 | 0 | 0 | 4826 |
