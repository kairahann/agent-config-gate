use crate::config::AcgConfig;
use crate::model::{
    ArtifactKind, Budget, Category, ContextIr, Finding, FrontmatterState, Layer, Range,
    RelatedLocation, Runtime, SavingsScope, Severity,
};
use crate::parse::frontmatter::parse_frontmatter;
use crate::rules::make_fingerprint;

pub const ANTIGRAVITY_RULE_RAW_CAP_BYTES: u64 = 24_000;
pub const ANTIGRAVITY_AGGREGATE_RULES_PROXY_BYTES: u64 = 80_000; // 20,000 tokens * 4 bytes/token proxy

/// Independent check for Antigravity's 20k-token aggregate rules demotion cutoff so
/// disabling `R01` cannot suppress the `completeness: "incomplete"` signal.
pub fn antigravity_rules_exceed_demotion_proxy(ir: &ContextIr) -> bool {
    if ir.runtime != Runtime::Antigravity {
        return false;
    }
    let total_rules_bytes: u64 = ir
        .rules
        .iter()
        .filter(|r| r.is_always_on)
        .map(|r| r.modeled_bytes.saturating_add(r.import_normalized_bytes))
        .fold(0u64, u64::saturating_add);
    total_rules_bytes > ANTIGRAVITY_AGGREGATE_RULES_PROXY_BYTES
}

/// R01: Modeled startup prefix budget (default `warn`, P1-2) + Antigravity 20k-token demotion notice.
/// Returns true if completeness must be marked `incomplete` (Antigravity 20k-token demotion cutoff).
pub fn run_r01(
    ir: &ContextIr,
    budget: &Budget,
    cfg: &AcgConfig,
    findings: &mut Vec<Finding>,
) -> bool {
    let mut forced_incomplete = false;

    if budget.modeled_prefix_bytes > cfg.budgets.max_active_bytes {
        let mut contributors: Vec<(u64, String)> = Vec::new();
        for r in &ir.rules {
            if r.is_always_on {
                let bytes = r.modeled_bytes.saturating_add(r.import_normalized_bytes);
                contributors.push((bytes, r.file.rel_path.clone()));
            }
        }
        for s in &ir.skills {
            if s.advertised && s.modeled_startup_bytes > 0 {
                contributors.push((s.modeled_startup_bytes, s.file.rel_path.clone()));
            }
        }
        if budget.agent_modeled_bytes > 0 {
            for o in &ir.other_files {
                if o.kind == ArtifactKind::Agent {
                    let bytes = match parse_frontmatter(&o.content) {
                        FrontmatterState::Parsed(fm) => fm.raw_normalized_bytes,
                        _ => o.raw_bytes_len,
                    };
                    if bytes > 0 {
                        contributors.push((bytes, o.rel_path.clone()));
                    }
                }
            }
        }
        contributors.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let related: Vec<RelatedLocation> = contributors
            .into_iter()
            .take(5)
            .map(|(b, file)| RelatedLocation {
                file,
                range: None,
                message: format!("Contributor: {b} modeled bytes"),
            })
            .collect();

        let overage = budget
            .modeled_prefix_bytes
            .saturating_sub(cfg.budgets.max_active_bytes);
        let lower_bound_note = if budget.mcp_configured_active_count > 0 || !ir.skips.is_empty() {
            " (lower bound: MCP or skipped sources exist)"
        } else {
            ""
        };
        findings.push(Finding {
            rule_id: "R01".to_string(),
            fingerprint: make_fingerprint("R01", Layer::Effective, None, "modeled_prefix_budget", 0),
            severity: Severity::Warn,
            category: Category::Budget,
            layer: Layer::Effective,
            file: None,
            range: None,
            related_locations: related,
            matched_bytes: budget.modeled_prefix_bytes,
            est_save_bytes: overage,
            savings_scope: SavingsScope::Prefix,
            message: format!(
                "Modeled startup prefix ({} B) exceeds policy-default budget ({} B){lower_bound_note}.",
                budget.modeled_prefix_bytes, cfg.budgets.max_active_bytes
            ),
            suggestion: "Move verbose guidelines out of always-on rules into on-demand skills or references/.".to_string(),
            suppressed: false,
            byte_span: None,
        });
    }

    if ir.runtime == Runtime::Antigravity {
        let total_rules_bytes = budget.rule_bytes.saturating_add(budget.import_bytes);
        if total_rules_bytes > ANTIGRAVITY_AGGREGATE_RULES_PROXY_BYTES {
            forced_incomplete = true;
            findings.push(Finding {
                rule_id: "R01".to_string(),
                fingerprint: make_fingerprint(
                    "R01",
                    Layer::Effective,
                    None,
                    "antigravity_20k_rules_demotion",
                    0,
                ),
                severity: Severity::Warn,
                category: Category::Budget,
                layer: Layer::Effective,
                file: None,
                range: None,
                related_locations: Vec::new(),
                matched_bytes: total_rules_bytes,
                est_save_bytes: total_rules_bytes.saturating_sub(ANTIGRAVITY_AGGREGATE_RULES_PROXY_BYTES),
                savings_scope: SavingsScope::Prefix,
                message: format!(
                    "Always-on Antigravity rules (~{} proxy tokens) exceed the 20,000-token defaultRulesBudget; runtime demotes overflow rules to path pointers.",
                    total_rules_bytes / 4
                ),
                suggestion: "Switch non-critical rules from trigger: always_on to model_decision or glob.".to_string(),
                suppressed: false,
                byte_span: None,
            });
        }
    }

    forced_incomplete
}

/// R12c: Tier 2 skill body caps (`24,000 B` preload; `46,080 B` [45 KiB] evaluated before `800 lines`;
/// runtime-documented on Antigravity, policy-default on Claude/OpenCode; P1-7).
pub fn run_r12c(ir: &ContextIr, cfg: &AcgConfig, findings: &mut Vec<Finding>) {
    let source_label = if ir.runtime == Runtime::Antigravity {
        "runtime-documented"
    } else {
        "policy-default"
    };

    for skill in &ir.skills {
        let body_bytes = skill.on_demand_body_bytes;
        let line_count = skill.body_line_count;

        // Evaluate 46,080 B hard ceiling BEFORE 800 lines, then 24,000 B preload cap
        if body_bytes > cfg.budgets.max_skill_body_hard_bytes {
            let over = body_bytes - cfg.budgets.max_skill_body_hard_bytes;
            findings.push(Finding {
                rule_id: "R12c".to_string(),
                fingerprint: make_fingerprint(
                    "R12c",
                    skill.file.layer,
                    Some(&skill.file.rel_path),
                    "skill_body_hard_bytes",
                    0,
                ),
                severity: Severity::Warn,
                category: Category::Truncation,
                layer: skill.file.layer,
                file: Some(skill.file.rel_path.clone()),
                range: Some(Range {
                    start_line: 1,
                    end_line: line_count.max(1),
                    start_col: 1,
                    end_col: 2,
                }),
                related_locations: Vec::new(),
                matched_bytes: body_bytes,
                est_save_bytes: over,
                savings_scope: SavingsScope::OnDemand,
                message: format!(
                    "SKILL.md body ({body_bytes} B) exceeds {source_label} single-read byte ceiling ({} B).",
                    cfg.budgets.max_skill_body_hard_bytes
                ),
                suggestion: "Move detailed reference tables into skill references/ files to stay under the read ceiling.".to_string(),
                suppressed: false,
                byte_span: None,
            });
        } else if line_count > cfg.budgets.max_skill_body_hard_lines {
            findings.push(Finding {
                rule_id: "R12c".to_string(),
                fingerprint: make_fingerprint(
                    "R12c",
                    skill.file.layer,
                    Some(&skill.file.rel_path),
                    "skill_body_hard_lines",
                    0,
                ),
                severity: Severity::Warn,
                category: Category::Truncation,
                layer: skill.file.layer,
                file: Some(skill.file.rel_path.clone()),
                range: Some(Range {
                    start_line: 1,
                    end_line: line_count,
                    start_col: 1,
                    end_col: 2,
                }),
                related_locations: Vec::new(),
                matched_bytes: body_bytes,
                est_save_bytes: 0,
                savings_scope: SavingsScope::None,
                message: format!(
                    "SKILL.md ({line_count} lines) exceeds {source_label} single-read line ceiling ({} lines).",
                    cfg.budgets.max_skill_body_hard_lines
                ),
                suggestion: "Split bulky sections into references/ markdown files for progressive disclosure.".to_string(),
                suppressed: false,
                byte_span: None,
            });
        } else if body_bytes > cfg.budgets.max_skill_body_preload_bytes {
            let over = body_bytes - cfg.budgets.max_skill_body_preload_bytes;
            findings.push(Finding {
                rule_id: "R12c".to_string(),
                fingerprint: make_fingerprint(
                    "R12c",
                    skill.file.layer,
                    Some(&skill.file.rel_path),
                    "skill_body_preload_bytes",
                    0,
                ),
                severity: Severity::Warn,
                category: Category::Truncation,
                layer: skill.file.layer,
                file: Some(skill.file.rel_path.clone()),
                range: Some(Range {
                    start_line: 1,
                    end_line: line_count.max(1),
                    start_col: 1,
                    end_col: 2,
                }),
                related_locations: Vec::new(),
                matched_bytes: body_bytes,
                est_save_bytes: over,
                savings_scope: SavingsScope::OnDemand,
                message: format!(
                    "SKILL.md body ({body_bytes} B) exceeds {source_label} preload threshold ({} B).",
                    cfg.budgets.max_skill_body_preload_bytes
                ),
                suggestion: "Keep SKILL.md concise and link bulky runbooks under references/.".to_string(),
                suppressed: false,
                byte_span: None,
            });
        }
    }
}

pub fn run_r12a(ir: &ContextIr, findings: &mut Vec<Finding>) {
    if ir.runtime != Runtime::Antigravity {
        return;
    }
    for rule in &ir.rules {
        if rule.expanded_raw_bytes > ANTIGRAVITY_RULE_RAW_CAP_BYTES {
            let over = rule.expanded_raw_bytes - ANTIGRAVITY_RULE_RAW_CAP_BYTES;
            findings.push(Finding {
                rule_id: "R12a".to_string(),
                fingerprint: make_fingerprint(
                    "R12a",
                    rule.file.layer,
                    Some(&rule.file.rel_path),
                    "antigravity_24kb_raw_cap",
                    0,
                ),
                severity: Severity::Error,
                category: Category::Truncation,
                layer: rule.file.layer,
                file: Some(rule.file.rel_path.clone()),
                range: Some(Range {
                    start_line: 1,
                    end_line: rule.file.line_count.max(1),
                    start_col: 1,
                    end_col: 2,
                }),
                related_locations: Vec::new(),
                matched_bytes: rule.expanded_raw_bytes,
                est_save_bytes: over,
                savings_scope: if rule.is_always_on {
                    SavingsScope::Prefix
                } else {
                    SavingsScope::OnDemand
                },
                message: format!(
                    "Antigravity rule is {} raw bytes after includes, exceeding the 24,000 B runtime per-file cap (silently truncated by {} B).",
                    rule.expanded_raw_bytes, over
                ),
                suggestion: "Split the rule or trim expanded @[label](path) includes below 24,000 raw bytes.".to_string(),
                suppressed: false,
                byte_span: None,
            });
        }
    }
}

/// R12b (M2): Claude Code skill `description + when_to_use > skillListingMaxDescChars`
/// Unicode scalar chars (`chars().count()`, default `1,536`, `warn`).
pub fn run_r12b(ir: &ContextIr, findings: &mut Vec<Finding>) {
    if ir.runtime != Runtime::Claude {
        return;
    }
    let limit = ir.claude_skill_max_desc_chars;
    for skill in &ir.skills {
        if !skill.advertised {
            continue;
        }
        let total_chars = skill
            .description_chars
            .saturating_add(skill.when_to_use_chars);
        if total_chars > limit {
            // The listing limit counts scalars, but savings are credited in UTF-8 bytes.
            let FrontmatterState::Parsed(fm) = &skill.frontmatter else {
                continue;
            };
            let fields = ["description", "when_to_use"]
                .into_iter()
                .filter_map(|key| fm.scalars.get(key));
            let matched_bytes: usize = fields.clone().map(String::len).sum();
            let kept_bytes: usize = fields
                .flat_map(|field| field.chars())
                .take(limit)
                .map(char::len_utf8)
                .sum();
            findings.push(Finding {
                rule_id: "R12b".to_string(),
                fingerprint: make_fingerprint(
                    "R12b",
                    skill.file.layer,
                    Some(&skill.file.rel_path),
                    "claude_desc_char_cap",
                    0,
                ),
                severity: Severity::Warn,
                category: Category::Truncation,
                layer: skill.file.layer,
                file: Some(skill.file.rel_path.clone()),
                range: Some(Range {
                    start_line: 1,
                    end_line: fm.end_line,
                    start_col: 1,
                    end_col: 2,
                }),
                related_locations: Vec::new(),
                matched_bytes: matched_bytes as u64,
                est_save_bytes: (matched_bytes - kept_bytes) as u64,
                savings_scope: SavingsScope::Prefix,
                message: format!(
                    "Claude skill description + when_to_use ({total_chars} chars) exceeds skillListingMaxDescChars ({limit} chars; silently truncated)."
                ),
                suggestion: "Shorten frontmatter description/when_to_use or raise skillListingMaxDescChars in .claude/settings.json.".to_string(),
                suppressed: false,
                byte_span: None,
            });
        }
    }
}
