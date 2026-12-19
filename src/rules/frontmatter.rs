use crate::config::AcgConfig;
use crate::model::{
    ArtifactKind, Category, ContextIr, Finding, FrontmatterState, Range, Runtime, SavingsScope,
    Severity, SkipCode, SkipEntry,
};
use crate::rules::make_fingerprint;

const VALID_ANTIGRAVITY_TRIGGERS: [&str; 4] = ["always_on", "model_decision", "glob", "manual"];

/// R08a (Antigravity rules/*.md triggers) & R08b (malformed frontmatter vs SKIP, per-runtime fields).
pub fn run_r08(
    ir: &ContextIr,
    cfg: &AcgConfig,
    findings: &mut Vec<Finding>,
    skips: &mut Vec<SkipEntry>,
) {
    let run_a = !cfg.disabled_rules.contains("R08a");
    let run_b = !cfg.disabled_rules.contains("R08b");

    // Rules (*.md inside rules/ ONLY — never GEMINI.md / AGENTS.md / CLAUDE.md)
    for rule in &ir.rules {
        if rule.file.kind != ArtifactKind::RuleScoped {
            continue;
        }
        match &rule.frontmatter {
            FrontmatterState::Malformed { line, reason } if run_b => {
                findings.push(Finding {
                    rule_id: "R08b".to_string(),
                    fingerprint: make_fingerprint(
                        "R08b",
                        rule.file.layer,
                        Some(&rule.file.rel_path),
                        "malformed_frontmatter",
                        0,
                    ),
                    severity: Severity::Error,
                    category: Category::Frontmatter,
                    layer: rule.file.layer,
                    file: Some(rule.file.rel_path.clone()),
                    range: Some(Range {
                        start_line: *line,
                        end_line: *line,
                        start_col: 1,
                        end_col: 2,
                    }),
                    related_locations: Vec::new(),
                    matched_bytes: 0,
                    est_save_bytes: 0,
                    savings_scope: SavingsScope::None,
                    message: format!("Malformed YAML frontmatter: {reason}"),
                    suggestion: "Fix YAML frontmatter delimiters and key/quote syntax.".to_string(),
                    suppressed: false,
                    byte_span: None,
                });
            }
            FrontmatterState::UnsupportedSubset { line, reason } => {
                skips.push(SkipEntry::new(
                    SkipCode::UnsupportedFrontmatterSyntax,
                    Some(rule.file.rel_path.clone()),
                    format!("Frontmatter line {line} uses valid YAML outside supported subset: {reason}"),
                ));
            }
            FrontmatterState::Absent if ir.runtime == Runtime::Antigravity && run_a => {
                emit_r08a_missing_trigger(rule, "Missing frontmatter 'trigger' field; Antigravity silently discards rules/*.md without a valid trigger.", findings);
            }
            FrontmatterState::Parsed(fm) if ir.runtime == Runtime::Antigravity && run_a => {
                match fm.scalars.get("trigger").map(String::as_str) {
                    None | Some("") => {
                        emit_r08a_missing_trigger(
                            rule,
                            "Missing 'trigger' in Antigravity rule frontmatter; runtime silently discards the file.",
                            findings,
                        );
                    }
                    Some(t) if !VALID_ANTIGRAVITY_TRIGGERS.contains(&t) => {
                        emit_r08a_missing_trigger(
                            rule,
                            &format!("Invalid Antigravity trigger '{t}'; expected one of always_on, model_decision, glob, manual."),
                            findings,
                        );
                    }
                    Some("model_decision") => {
                        let has_desc = fm
                            .scalars
                            .get("description")
                            .map(|s| !s.trim().is_empty())
                            .unwrap_or(false);
                        if !has_desc {
                            emit_r08a_missing_trigger(
                                rule,
                                "Antigravity trigger 'model_decision' requires a non-empty 'description' field.",
                                findings,
                            );
                        }
                    }
                    Some("glob") => {
                        let has_globs = fm
                            .scalars
                            .get("globs")
                            .map(|s| !s.trim().is_empty())
                            .unwrap_or(false)
                            || fm
                                .lists
                                .get("globs")
                                .map(|l| !l.is_empty())
                                .unwrap_or(false);
                        if !has_globs {
                            emit_r08a_missing_trigger(
                                rule,
                                "Antigravity trigger 'glob' requires a non-empty 'globs' field.",
                                findings,
                            );
                        }
                    }
                    Some(_) => {}
                }
            }
            _ => {}
        }
    }

    // Skills (SKILL.md)
    for skill in &ir.skills {
        match &skill.frontmatter {
            FrontmatterState::Malformed { line, reason } if run_b => {
                findings.push(Finding {
                    rule_id: "R08b".to_string(),
                    fingerprint: make_fingerprint(
                        "R08b",
                        skill.file.layer,
                        Some(&skill.file.rel_path),
                        "malformed_frontmatter",
                        0,
                    ),
                    severity: Severity::Error,
                    category: Category::Frontmatter,
                    layer: skill.file.layer,
                    file: Some(skill.file.rel_path.clone()),
                    range: Some(Range {
                        start_line: *line,
                        end_line: *line,
                        start_col: 1,
                        end_col: 2,
                    }),
                    related_locations: Vec::new(),
                    matched_bytes: 0,
                    est_save_bytes: 0,
                    savings_scope: SavingsScope::None,
                    message: format!("Malformed SKILL.md YAML frontmatter: {reason}"),
                    suggestion: "Repair opening/closing '---' delimiters and YAML syntax."
                        .to_string(),
                    suppressed: false,
                    byte_span: None,
                });
            }
            FrontmatterState::UnsupportedSubset { line, reason } => {
                skips.push(SkipEntry::new(
                    SkipCode::UnsupportedFrontmatterSyntax,
                    Some(skill.file.rel_path.clone()),
                    format!("SKILL.md frontmatter line {line} uses valid YAML outside supported subset: {reason}"),
                ));
            }
            FrontmatterState::Absent if ir.runtime == Runtime::Antigravity && run_b => {
                findings.push(Finding {
                    rule_id: "R08b".to_string(),
                    fingerprint: make_fingerprint(
                        "R08b",
                        skill.file.layer,
                        Some(&skill.file.rel_path),
                        "missing_frontmatter",
                        0,
                    ),
                    severity: Severity::Error,
                    category: Category::Frontmatter,
                    layer: skill.file.layer,
                    file: Some(skill.file.rel_path.clone()),
                    range: Some(Range {
                        start_line: 1,
                        end_line: 1,
                        start_col: 1,
                        end_col: 2,
                    }),
                    related_locations: Vec::new(),
                    matched_bytes: 0,
                    est_save_bytes: 0,
                    savings_scope: SavingsScope::None,
                    message: "Antigravity SKILL.md is missing leading YAML frontmatter with a required 'description'.".to_string(),
                    suggestion: "Add a leading '---' YAML frontmatter block with 'name' and 'description'.".to_string(),
                    suppressed: false,
                    byte_span: None,
                });
            }
            FrontmatterState::Parsed(fm) if ir.runtime == Runtime::Antigravity && run_b => {
                // P0-5: Folder == name NOT enforced. Missing description = error; missing name = info.
                let has_desc = fm
                    .scalars
                    .get("description")
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
                if !has_desc {
                    findings.push(Finding {
                        rule_id: "R08b".to_string(),
                        fingerprint: make_fingerprint(
                            "R08b",
                            skill.file.layer,
                            Some(&skill.file.rel_path),
                            "missing_description",
                            0,
                        ),
                        severity: Severity::Error,
                        category: Category::Frontmatter,
                        layer: skill.file.layer,
                        file: Some(skill.file.rel_path.clone()),
                        range: Some(Range {
                            start_line: 1,
                            end_line: fm.end_line,
                            start_col: 1,
                            end_col: 2,
                        }),
                        related_locations: Vec::new(),
                        matched_bytes: 0,
                        est_save_bytes: 0,
                        savings_scope: SavingsScope::None,
                        message: "Antigravity SKILL.md frontmatter is missing required 'description' field.".to_string(),
                        suggestion: "Add a concise 'description' explaining what the skill does and when to activate it.".to_string(),
                        suppressed: false,
                        byte_span: None,
                    });
                }

                let has_name = fm
                    .scalars
                    .get("name")
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
                if !has_name {
                    findings.push(Finding {
                        rule_id: "R08b".to_string(),
                        fingerprint: make_fingerprint(
                            "R08b",
                            skill.file.layer,
                            Some(&skill.file.rel_path),
                            "missing_name_info",
                            0,
                        ),
                        severity: Severity::Info,
                        category: Category::Frontmatter,
                        layer: skill.file.layer,
                        file: Some(skill.file.rel_path.clone()),
                        range: Some(Range {
                            start_line: 1,
                            end_line: fm.end_line,
                            start_col: 1,
                            end_col: 2,
                        }),
                        related_locations: Vec::new(),
                        matched_bytes: 0,
                        est_save_bytes: 0,
                        savings_scope: SavingsScope::None,
                        message: "Antigravity SKILL.md omits 'name' (public docs default to folder name; installed docs mark it required).".to_string(),
                        suggestion: "Add an explicit 'name' field to avoid ambiguity across Antigravity versions.".to_string(),
                        suppressed: false,
                        byte_span: None,
                    });
                }
            }
            _ => {}
        }
    }
}

fn emit_r08a_missing_trigger(
    rule: &crate::model::RuleArtifact,
    msg: &str,
    findings: &mut Vec<Finding>,
) {
    findings.push(Finding {
        rule_id: "R08a".to_string(),
        fingerprint: make_fingerprint(
            "R08a",
            rule.file.layer,
            Some(&rule.file.rel_path),
            "invalid_or_missing_trigger",
            0,
        ),
        severity: Severity::Error,
        category: Category::Frontmatter,
        layer: rule.file.layer,
        file: Some(rule.file.rel_path.clone()),
        range: Some(Range {
            start_line: 1,
            end_line: 1,
            start_col: 1,
            end_col: 2,
        }),
        related_locations: Vec::new(),
        matched_bytes: 0,
        est_save_bytes: 0,
        savings_scope: SavingsScope::None,
        message: msg.to_string(),
        suggestion:
            "Add a valid frontmatter 'trigger' (always_on, model_decision, glob, or manual)."
                .to_string(),
        suppressed: false,
        byte_span: None,
    });
}
