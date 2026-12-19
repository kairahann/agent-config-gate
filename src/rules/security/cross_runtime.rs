use crate::config::AcgConfig;
use crate::model::{
    ArtifactKind, ByteSpan, Category, ContextIr, Finding, LoadedFile, Runtime, SavingsScope,
    Severity, SkipCode, SkipEntry,
};
use crate::parse::ac::{has_word_boundaries, AhoCorasick};
use crate::rules::cache::RuleParseCache;
use crate::rules::make_fingerprint;

/// R07: Fixed other-runtime path literals via ASCII-folding Aho-Corasick (skipping code fences
/// and inline code). Scans rules & skills (`warn`) and recursive `references/**/*.md` (`info`).
pub(crate) fn run_r07(
    ir: &ContextIr,
    cfg: &AcgConfig,
    cache: &mut RuleParseCache<'_>,
    findings: &mut Vec<Finding>,
    skips: &mut Vec<SkipEntry>,
) {
    let mut literals: Vec<String> = match ir.runtime {
        Runtime::Antigravity => vec![
            "~/.claude/".into(),
            ".claude/".into(),
            "CLAUDE.md".into(),
            ".mcp.json".into(),
            "~/.config/opencode/".into(),
            ".opencode/".into(),
            "opencode.json".into(),
            "opencode.jsonc".into(),
        ],
        Runtime::Claude => vec![
            "~/.gemini/".into(),
            ".agents/".into(),
            "GEMINI.md".into(),
            "mcp_config.json".into(),
            "~/.config/opencode/".into(),
            ".opencode/".into(),
            "opencode.json".into(),
            "opencode.jsonc".into(),
        ],
        Runtime::OpenCode => vec![
            "~/.gemini/".into(),
            "GEMINI.md".into(),
            "mcp_config.json".into(),
            "~/.claude/".into(),
            "CLAUDE.local.md".into(),
            ".mcp.json".into(),
        ],
    };
    for extra in &cfg.r07_cross_runtime_literals {
        if !extra.is_empty() && !literals.contains(extra) {
            literals.push(extra.clone());
        }
    }

    let ac = match AhoCorasick::build(&literals, true) {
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
            let lit = &literals[m.pattern_id];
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
                severity: sev,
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
