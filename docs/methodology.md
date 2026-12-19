# Optimization Methodology & Negative-ROI Lessons

## 1. Progressive Disclosure (3 Tiers)
- Tier 1 (Startup): Keep shared instructions and advertised skill descriptions short. The [runtime profile](../README.md#supported-runtimes) determines which files count at startup.
- Tier 2 (On-demand): Put task instructions in the `SKILL.md` body. For R12c, `24,000 B` for preload and `46,080 B` or `800 lines` for a single read are modeled Antigravity limits. For Claude Code and OpenCode they are configurable policy defaults.
- Tier 3 (Reference files): Heavy examples, matrices, and design tables moved into `skills/<name>/references/*.md`.

Typical progressive-disclosure splits move large checklists, examples, and language tables out of `SKILL.md` into `references/*.md`, substantially reducing on-demand preload payloads while keeping startup frontmatter compact.

## 2. Manual-Only Gating Across Runtimes
For rarely used skills, check that you can still invoke them manually after changing discovery settings.
- Claude Code: set `disable-model-invocation: true` in `SKILL.md` frontmatter and keep `user-invocable` enabled for manual use.
- Antigravity: the `acg` profile models `disable-model-invocation: true` as removing a skill from the advertised list. Verify manual and automatic invocation in your installed Antigravity version; the public Antigravity documentation lists `disable-slash-command` rather than this flag, so this is a modeled behavior, not a versioned vendor guarantee.
- [OpenCode V2](https://opencode.ai/docs/skills/): set `opencode/autoinvoke: false` under `metadata` or use `disable-model-invocation: true` to hide a skill from the advertised list. Discovery and permission to load a skill are separate settings. Check your installed version.

## 3. Local CLIs Over Heavy MCP Servers
If your runtime loads tool schemas at startup, compare a focused local CLI such as `gh` or `kubectl` with the MCP server for the same task. Document supported flags such as `--limit` and `--columns` in `AGENTS.md` to reduce output. Check actual response sizes: formatting alone does not bound the result.

## 4. Negative-ROI Optimizations (Deliberately Skipped)
- Large reads: check the runtime's existing read limits and measure hook latency before adding a `PreToolUse` hook.
- Markdown formatting: keep headings and tables that help reviewers. Compare startup and on-demand bytes separately.
- Multi-agent review: we chose a single focused review skill. Measure equivalent tasks before drawing conclusions about cost.

## 5. Isolating a Static Profile Check
Copy one runtime's configuration and its local references into a temporary project. From that directory run `acg check --runtime <target> --scope project --no-path-probe`, replacing `<target>` with `antigravity`, `claude` or `opencode`. Inspect findings and skips for missing dependencies. `--runtime` selects the static profile; shared checks such as `R09*` still cover all supported configurations in scope. This exercise does not test live runtime loading.
