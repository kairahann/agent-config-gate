# Optional Contradiction Audit Prompt (LLM-Assisted)

Semantic contradictions between rules (for example, `AGENTS.md` requiring "80%+ coverage" while a review skill says "prefer one behavioral test over coverage percentages") cannot be detected deterministically. `acg` intentionally leaves them out of static checks.

When you want a one-off semantic audit, run this read-only prompt in any agent or LLM session:

```text
Audit my global rule file (AGENTS.md or CLAUDE.md) and installed SKILL.md files read-only.
Do not edit any files. Report only concrete, line-cited cases in three sections:
1. Direct contradictions between the global rule file and any SKILL.md (cite file:line for both sides).
2. Rules that are duplicated semantically across files (not just verbatim lines).
3. Ambiguous skill descriptions that overlap in trigger scope (suggest a one-line scope boundary).
If a section has zero real findings, write "None".
```
