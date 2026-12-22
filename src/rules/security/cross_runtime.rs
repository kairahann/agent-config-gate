use std::sync::OnceLock;

use crate::config::AcgConfig;
use crate::model::{
    ArtifactKind, ByteSpan, Category, ContextIr, Finding, LoadedFile, Runtime, SavingsScope,
    Severity, SkipCode, SkipEntry,
};
use crate::parse::ac::{has_word_boundaries, AhoCorasick};
use crate::rules::cache::RuleParseCache;
use crate::rules::make_fingerprint;

const R07_ANTIGRAVITY_LITERALS: &[&str] = &[
    "~/.claude/",
    ".claude/",
    "CLAUDE.md",
    ".mcp.json",
    "~/.config/opencode/",
    ".opencode/",
    "opencode.json",
    "opencode.jsonc",
    ".cursorrules",
    ".cursor/rules/",
    ".cursor/mcp.json",
    ".github/copilot-instructions.md",
    ".github/instructions/",
    ".vscode/mcp.json",
];

const R07_CLAUDE_LITERALS: &[&str] = &[
    "~/.gemini/",
    ".agents/",
    "GEMINI.md",
    "mcp_config.json",
    "~/.config/opencode/",
    ".opencode/",
    "opencode.json",
    "opencode.jsonc",
    ".cursorrules",
    ".cursor/rules/",
    ".cursor/mcp.json",
    ".github/copilot-instructions.md",
    ".github/instructions/",
    ".vscode/mcp.json",
];

const R07_OPENCODE_LITERALS: &[&str] = &[
    "~/.gemini/",
    "GEMINI.md",
    "mcp_config.json",
    "~/.claude/",
    "CLAUDE.local.md",
    ".mcp.json",
    ".cursorrules",
    ".cursor/rules/",
    ".cursor/mcp.json",
    ".github/copilot-instructions.md",
    ".github/instructions/",
    ".vscode/mcp.json",
];

const R07_CURSOR_LITERALS: &[&str] = &[
    "~/.gemini/",
    "GEMINI.md",
    "mcp_config.json",
    "~/.claude/",
    "CLAUDE.md",
    ".mcp.json",
    "~/.config/opencode/",
    ".opencode/",
    "opencode.json",
    "opencode.jsonc",
    ".github/copilot-instructions.md",
    ".github/instructions/",
    ".vscode/mcp.json",
];

const R07_COPILOT_LITERALS: &[&str] = &[
    "~/.gemini/",
    "GEMINI.md",
    "mcp_config.json",
    "~/.claude/",
    "CLAUDE.md",
    ".mcp.json",
    "~/.config/opencode/",
    ".opencode/",
    "opencode.json",
    "opencode.jsonc",
    ".cursorrules",
    ".cursor/rules/",
    ".cursor/mcp.json",
];

fn default_r07_literals(runtime: Runtime) -> &'static [&'static str] {
    match runtime {
        Runtime::Antigravity => R07_ANTIGRAVITY_LITERALS,
        Runtime::Claude => R07_CLAUDE_LITERALS,
        Runtime::OpenCode => R07_OPENCODE_LITERALS,
        Runtime::Cursor => R07_CURSOR_LITERALS,
        Runtime::Copilot => R07_COPILOT_LITERALS,
    }
}

fn default_r07_automaton(runtime: Runtime) -> &'static AhoCorasick {
    static AG_AC: OnceLock<AhoCorasick> = OnceLock::new();
    static CL_AC: OnceLock<AhoCorasick> = OnceLock::new();
    static OC_AC: OnceLock<AhoCorasick> = OnceLock::new();
    static CU_AC: OnceLock<AhoCorasick> = OnceLock::new();
    static CO_AC: OnceLock<AhoCorasick> = OnceLock::new();
    let slot = match runtime {
        Runtime::Antigravity => &AG_AC,
        Runtime::Claude => &CL_AC,
        Runtime::OpenCode => &OC_AC,
        Runtime::Cursor => &CU_AC,
        Runtime::Copilot => &CO_AC,
    };
    slot.get_or_init(|| {
        AhoCorasick::build(default_r07_literals(runtime), true)
            .expect("built-in R07 literal set must compile")
    })
}

/// R07: Fixed other-runtime path literals via ASCII-folding Aho-Corasick (skipping code fences
/// and inline code). Scans rules & skills (`warn`) and recursive `references/**/*.md` (`info`).
pub(crate) fn run_r07(
    ir: &ContextIr,
    cfg: &AcgConfig,
    cache: &mut RuleParseCache<'_>,
    findings: &mut Vec<Finding>,
    skips: &mut Vec<SkipEntry>,
) {
    let base_lits = default_r07_literals(ir.runtime);
    let custom_lits: Vec<String>;
    let custom_ac: AhoCorasick;
    let (ac, lit_count): (&AhoCorasick, usize) = if cfg.r07_cross_runtime_literals.is_empty() {
        custom_lits = Vec::new();
        (default_r07_automaton(ir.runtime), base_lits.len())
    } else {
        let mut lits: Vec<String> = base_lits.iter().map(|s| (*s).to_string()).collect();
        for extra in &cfg.r07_cross_runtime_literals {
            if !extra.is_empty() && !lits.contains(extra) {
                lits.push(extra.clone());
            }
        }
        custom_ac = match AhoCorasick::build(&lits, true) {
            Ok(ac) => ac,
            Err(msg) => {
                skips.push(SkipEntry::new(
                    SkipCode::AcMatchCapReached,
                    None,
                    format!("Aho-Corasick build cap reached during R07 setup: {msg}"),
                ));
                return;
            }
        };
        custom_lits = lits;
        (&custom_ac, custom_lits.len())
    };
    let lit_at = |idx: usize| -> &str {
        if custom_lits.is_empty() {
            base_lits[idx]
        } else {
            custom_lits[idx].as_str()
        }
    };
    let _ = lit_count;

    let mut targets: Vec<(&LoadedFile, Severity)> = Vec::new();
    for r in &ir.rules {
        targets.push((&r.file, Severity::Warn));
    }
    for s in &ir.skills {
        targets.push((&s.file, Severity::Warn));
    }
    for o in &ir.other_files {
        if o.kind == ArtifactKind::Reference {
            targets.push((o, Severity::Info));
        }
    }

    for (file, sev) in targets {
        cache.prepare_for_r07(file);
        let (md, li) = cache.get_r07_bundle(file);
        let res = ac.find_all(&file.content);
        if res.cap_reached {
            skips.push(SkipEntry::new(
                SkipCode::AcMatchCapReached,
                Some(file.rel_path.clone()),
                "Aho-Corasick match cap (10000) reached during R07 scan.",
            ));
        }
        for (ord, m) in res.matches.iter().enumerate() {
            if md.is_in_closed_fence(m.start) || md.is_in_inline_code(m.start) {
                continue;
            }
            let lit = lit_at(m.pattern_id);
            let effective_sev = if sev == Severity::Warn
                && is_shared_agents_md(&file.rel_path)
                && referenced_runtime_exists(&ir.project_root, lit)
            {
                Severity::Info
            } else {
                sev
            };
            let range = li.span_to_range(&file.content, m.start, m.end);
            findings.push(Finding {
                rule_id: "R07".to_string(),
                fingerprint: make_fingerprint(
                    "R07",
                    file.layer,
                    Some(&file.rel_path),
                    &format!("cross_rt:{lit}"),
                    ord,
                ),
                severity: effective_sev,
                category: Category::Leak,
                layer: file.layer,
                file: Some(file.rel_path.clone()),
                range: Some(range),
                related_locations: Vec::new(),
                matched_bytes: (m.end - m.start) as u64,
                est_save_bytes: 0,
                savings_scope: SavingsScope::None,
                message: format!(
                    "Cross-runtime path literal '{lit}' found in {} configuration.",
                    ir.runtime.as_str()
                ),
                suggestion: "Replace or remove foreign runtime path references.".to_string(),
                suppressed: false,
                byte_span: Some(ByteSpan {
                    start: m.start,
                    end: m.end,
                }),
            });
        }
    }
}

fn is_shared_agents_md(rel_path: &str) -> bool {
    rel_path
        .rsplit(['/', '\\'])
        .next()
        .is_some_and(|n| n.eq_ignore_ascii_case("AGENTS.md"))
}

fn referenced_runtime_exists(project_root: &std::path::Path, lit: &str) -> bool {
    let low = lit.to_ascii_lowercase();
    if low.contains("claude") || low.contains(".mcp.json") {
        return project_root.join("CLAUDE.md").exists()
            || project_root.join(".claude").is_dir()
            || project_root.join(".mcp.json").exists();
    }
    if low.contains("opencode") {
        return project_root.join("opencode.json").exists()
            || project_root.join("opencode.jsonc").exists()
            || project_root.join(".opencode").is_dir();
    }
    if low.contains("gemini") || low.contains(".agents") || low.contains("mcp_config.json") {
        return project_root.join("GEMINI.md").exists()
            || project_root.join(".agents").is_dir()
            || project_root.join(".agent").is_dir();
    }
    if low.contains("cursor") {
        return project_root.join(".cursorrules").exists() || project_root.join(".cursor").is_dir();
    }
    if low.contains("copilot")
        || low.contains(".github/instructions")
        || low.contains(".vscode/mcp.json")
    {
        return project_root
            .join(".github")
            .join("copilot-instructions.md")
            .exists()
            || project_root.join(".github").join("instructions").is_dir()
            || project_root.join(".vscode").join("mcp.json").exists();
    }
    false
}

/// R14: Opt-in custom forbidden fixed literals from `acg.config.json` via `ac.rs`
/// with std scalar word boundaries (output passes global `redact()`).
pub(crate) fn run_r14(
    ir: &ContextIr,
    cfg: &AcgConfig,
    cache: &mut RuleParseCache<'_>,
    findings: &mut Vec<Finding>,
    skips: &mut Vec<SkipEntry>,
) {
    if cfg.r14_forbidden_literals.is_empty() {
        return;
    }
    let ac = match AhoCorasick::build(&cfg.r14_forbidden_literals, !cfg.r14_case_sensitive) {
        Ok(ac) => ac,
        Err(msg) => {
            skips.push(SkipEntry::new(
                SkipCode::AcMatchCapReached,
                None,
                format!("Aho-Corasick build cap reached during R14 setup: {msg}"),
            ));
            return;
        }
    };

    let mut targets: Vec<&LoadedFile> = Vec::new();
    for r in &ir.rules {
        targets.push(&r.file);
    }
    for s in &ir.skills {
        targets.push(&s.file);
    }

    for file in targets {
        let res = ac.find_all_filtered(&file.content, |m| {
            has_word_boundaries(&file.content, m.start, m.end)
        });
        if res.cap_reached {
            skips.push(SkipEntry::new(
                SkipCode::AcMatchCapReached,
                Some(file.rel_path.clone()),
                "Aho-Corasick match cap (10000) reached during R14 scan.",
            ));
        }
        if res.matches.is_empty() {
            continue;
        }
        let li = cache.line_index(file);
        for (ord, m) in res.matches.into_iter().enumerate() {
            let pat = &cfg.r14_forbidden_literals[m.pattern_id];
            let range = li.span_to_range(&file.content, m.start, m.end);
            findings.push(Finding {
                rule_id: "R14".to_string(),
                fingerprint: make_fingerprint(
                    "R14",
                    file.layer,
                    Some(&file.rel_path),
                    &format!("forbidden_idx:{}", m.pattern_id),
                    ord,
                ),
                severity: Severity::Warn,
                category: Category::Policy,
                layer: file.layer,
                file: Some(file.rel_path.clone()),
                range: Some(range),
                related_locations: Vec::new(),
                matched_bytes: (m.end - m.start) as u64,
                est_save_bytes: 0,
                savings_scope: SavingsScope::None,
                message: format!(
                    "Configured forbidden literal #{} matched (len={}).",
                    m.pattern_id + 1,
                    pat.len()
                ),
                suggestion: "Remove or replace the forbidden term per acg.config.json policy."
                    .to_string(),
                suppressed: false,
                byte_span: Some(ByteSpan {
                    start: m.start,
                    end: m.end,
                }),
            });
        }
    }
}
