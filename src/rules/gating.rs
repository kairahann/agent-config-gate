use crate::config::AcgConfig;
use crate::model::{
    Category, ContextIr, Finding, FrontmatterState, Range, Runtime, SavingsScope, Severity,
};
use crate::rules::make_fingerprint;

/// R06: Active (advertised) skill metadata > maxSkillFmBytes (`220 B`) or matching `r06RareKeywords`.
pub fn run_r06(ir: &ContextIr, cfg: &AcgConfig, findings: &mut Vec<Finding>) {
    let rare_lower: Vec<String> = cfg
        .r06_rare_keywords
        .iter()
        .map(|k| k.to_ascii_lowercase())
        .collect();

    for skill in &ir.skills {
        if !skill.advertised {
            continue;
        }
        let fm_end = match &skill.frontmatter {
            FrontmatterState::Parsed(fm) => fm.end_line,
            _ => 1,
        };
        let desc_lower = match &skill.frontmatter {
            FrontmatterState::Parsed(fm) => fm
                .scalars
                .get("description")
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default(),
            _ => String::new(),
        };
        let name_lower = skill.folder_name.to_ascii_lowercase();

        let over_fm = skill.modeled_startup_bytes > cfg.budgets.max_skill_fm_bytes;
        let matched_kw = rare_lower
            .iter()
            .find(|kw| desc_lower.contains(kw.as_str()) || name_lower.contains(kw.as_str()));

        if !over_fm && matched_kw.is_none() {
            continue;
        }

        let suggestion = match ir.runtime {
            Runtime::OpenCode => "Hide rarely used skills via V2 permissions[] 'deny', 'disable-model-invocation: true', or 'metadata.opencode/autoinvoke: false' (note: 'ask' still advertises).".to_string(),
            Runtime::Antigravity | Runtime::Claude | Runtime::Cursor | Runtime::Copilot => "Consider gating rare skills with 'disable-model-invocation: true' or moving detail into references/ without harming trigger clarity.".to_string(),
        };

        let reason = match (over_fm, matched_kw) {
            (true, Some(kw)) => format!(
                "Advertised skill metadata ({} B > {} B) also matches rare keyword '{kw}'.",
                skill.modeled_startup_bytes, cfg.budgets.max_skill_fm_bytes
            ),
            (true, None) => format!(
                "Advertised skill startup metadata ({} B) exceeds policy-default budget ({} B).",
                skill.modeled_startup_bytes, cfg.budgets.max_skill_fm_bytes
            ),
            (false, Some(kw)) => format!(
                "Advertised skill matches rare-domain keyword '{kw}' and may be a manual-gate candidate."
            ),
            (false, None) => unreachable!(),
        };

        let est_save = if over_fm {
            skill
                .modeled_startup_bytes
                .saturating_sub(cfg.budgets.max_skill_fm_bytes)
        } else {
            skill.modeled_startup_bytes
        };

        findings.push(Finding {
            rule_id: "R06".to_string(),
            fingerprint: make_fingerprint(
                "R06",
                skill.file.layer,
                Some(&skill.file.rel_path),
                "manual_gate_candidate",
                0,
            ),
            severity: Severity::Warn,
            category: Category::Gating,
            layer: skill.file.layer,
            file: Some(skill.file.rel_path.clone()),
            range: Some(Range {
                start_line: 1,
                end_line: fm_end,
                start_col: 1,
                end_col: 2,
            }),
            related_locations: Vec::new(),
            matched_bytes: skill.modeled_startup_bytes,
            est_save_bytes: est_save,
            savings_scope: SavingsScope::Prefix,
            message: reason,
            suggestion,
            suppressed: false,
            byte_span: None,
        });
    }
}
