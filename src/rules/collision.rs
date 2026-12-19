use std::collections::{BTreeMap, BTreeSet};

use crate::model::{
    Category, ContextIr, Finding, FrontmatterState, Layer, Range, RelatedLocation, Runtime,
    SavingsScope, Severity, SkillArtifact,
};
use crate::rules::make_fingerprint;

const JACCARD_THRESHOLD: f64 = 0.5;
const MIN_JACCARD_TOKENS: usize = 4;

/// R03:
/// - Exact duplicate advertised skill ID/name WITHIN THE SAME LAYER -> `error` (P1-4)
/// - Cross-layer same-name override -> `info` (shadow)
/// - Mirrored `.claude/skills` <-> `.agents/skills` in OpenCode -> `info`
/// - Exact sorted interned-token Jaccard >= 0.5 (>= 4 tokens) strictly among advertised skills -> `warn` (B6)
pub fn run_r03(ir: &ContextIr, findings: &mut Vec<Finding>) {
    let advertised: Vec<&SkillArtifact> = ir.skills.iter().filter(|s| s.advertised).collect();
    if advertised.len() < 2 {
        return;
    }

    // 1. Group by canonical skill ID (normalized lowercase ASCII name or folder name)
    let eff_ids: Vec<_> = advertised
        .iter()
        .map(|s| effective_skill_id(s, ir.runtime))
        .collect();
    let mut by_name: BTreeMap<&str, Vec<&SkillArtifact>> = BTreeMap::new();
    for (skill, id) in advertised.iter().zip(&eff_ids) {
        by_name.entry(id).or_default().push(skill);
    }

    for (skill_id, group) in &by_name {
        if group.len() < 2 {
            continue;
        }
        let mut by_layer: BTreeMap<Layer, Vec<&SkillArtifact>> = BTreeMap::new();
        for s in group {
            by_layer.entry(s.file.layer).or_default().push(s);
        }

        // Same-layer duplicates
        for (&layer, layer_skills) in &by_layer {
            if layer_skills.len() < 2 {
                continue;
            }
            let first = layer_skills[0];
            let all_strict_mirror = ir.runtime == Runtime::OpenCode
                && layer_skills.len() == 2
                && is_cross_tool_skill_mirror(
                    &layer_skills[0].file.rel_path,
                    &layer_skills[1].file.rel_path,
                );
            for (ord, dup) in layer_skills.iter().skip(1).enumerate() {
                let (sev, msg, sug, anchor) = if all_strict_mirror {
                    (
                        Severity::Info,
                        format!(
                            "Skill '{skill_id}' is mirrored across cross-tool directories ('{}' and '{}').",
                            first.file.rel_path, dup.file.rel_path
                        ),
                        "Keep one canonical copy if cross-tool mirroring is unintended.".to_string(),
                        format!("mirror:{skill_id}"),
                    )
                } else {
                    (
                        Severity::Error,
                        format!(
                            "Duplicate advertised skill ID/name '{skill_id}' in the same '{}' layer (also at '{}').",
                            layer.as_str(),
                            first.file.rel_path
                        ),
                        "Rename or consolidate duplicate skills within the same layer so activation is unambiguous.".to_string(),
                        format!("dup_same_layer:{skill_id}"),
                    )
                };

                findings.push(Finding {
                    rule_id: "R03".to_string(),
                    fingerprint: make_fingerprint(
                        "R03",
                        dup.file.layer,
                        Some(&dup.file.rel_path),
                        &anchor,
                        ord,
                    ),
                    severity: sev,
                    category: Category::Collision,
                    layer: dup.file.layer,
                    file: Some(dup.file.rel_path.clone()),
                    range: Some(Range {
                        start_line: 1,
                        end_line: 1,
                        start_col: 1,
                        end_col: 2,
                    }),
                    related_locations: vec![RelatedLocation {
                        file: first.file.rel_path.clone(),
                        range: Some(Range {
                            start_line: 1,
                            end_line: 1,
                            start_col: 1,
                            end_col: 2,
                        }),
                        message: format!("Colliding skill '{skill_id}'"),
                    }],
                    matched_bytes: dup.modeled_startup_bytes,
                    est_save_bytes: if sev == Severity::Error {
                        dup.modeled_startup_bytes
                    } else {
                        0
                    },
                    savings_scope: if sev == Severity::Error {
                        SavingsScope::Prefix
                    } else {
                        SavingsScope::None
                    },
                    message: msg,
                    suggestion: sug,
                    suppressed: false,
                    byte_span: None,
                });
            }
        }

        // Cross-layer shadowing -> info (P1-4)
        if by_layer.len() >= 2 {
            let user_skill = by_layer.get(&Layer::User).and_then(|v| v.first()).copied();
            let proj_skill = by_layer
                .get(&Layer::Project)
                .and_then(|v| v.first())
                .copied();
            if let (Some(u), Some(p)) = (user_skill, proj_skill) {
                findings.push(Finding {
                    rule_id: "R03".to_string(),
                    fingerprint: make_fingerprint(
                        "R03",
                        p.file.layer,
                        Some(&p.file.rel_path),
                        &format!("shadow_cross_layer:{skill_id}"),
                        0,
                    ),
                    severity: Severity::Info,
                    category: Category::Collision,
                    layer: p.file.layer,
                    file: Some(p.file.rel_path.clone()),
                    range: Some(Range {
                        start_line: 1,
                        end_line: 1,
                        start_col: 1,
                        end_col: 2,
                    }),
                    related_locations: vec![RelatedLocation {
                        file: u.file.rel_path.clone(),
                        range: Some(Range {
                            start_line: 1,
                            end_line: 1,
                            start_col: 1,
                            end_col: 2,
                        }),
                        message: format!("Shadowed user-layer skill '{skill_id}'"),
                    }],
                    matched_bytes: 0,
                    est_save_bytes: 0,
                    savings_scope: SavingsScope::None,
                    message: format!(
                        "Project skill '{skill_id}' shadows user-layer skill '{}'.",
                        u.file.rel_path
                    ),
                    suggestion: "Confirm project override is intentional or rename if both skills should remain active.".to_string(),
                    suppressed: false,
                    byte_span: None,
                });
            }
        }
    }

    // 2. Exact interned-token Jaccard >= 0.5 strictly among advertised skills (B6)
    let mut interner: BTreeMap<String, u32> = BTreeMap::new();
    let mut token_sets: Vec<Vec<u32>> = Vec::with_capacity(advertised.len());

    for skill in &advertised {
        let desc = match &skill.frontmatter {
            FrontmatterState::Parsed(fm) => fm
                .scalars
                .get("description")
                .map(String::as_str)
                .unwrap_or(""),
            _ => "",
        };
        let mut ids = BTreeSet::new();
        for tok in tokenize_ascii(desc) {
            let next_id = interner.len() as u32;
            let id = *interner.entry(tok).or_insert(next_id);
            ids.insert(id);
        }
        token_sets.push(ids.into_iter().collect());
    }

    let mut jaccard_ord = 0usize;
    for i in 0..advertised.len() {
        if token_sets[i].len() < MIN_JACCARD_TOKENS {
            continue;
        }
        for j in (i + 1)..advertised.len() {
            if token_sets[j].len() < MIN_JACCARD_TOKENS {
                continue;
            }
            // Skip exact same-ID pairs already handled above
            if eff_ids[i] == eff_ids[j] {
                continue;
            }
            // Even a subset cannot exceed the ratio of the two set sizes.
            let (a, b) = (token_sets[i].len(), token_sets[j].len());
            if (a.min(b) as f64) < JACCARD_THRESHOLD * a.max(b) as f64 {
                continue;
            }
            let sim = sorted_jaccard(&token_sets[i], &token_sets[j]);
            if sim >= JACCARD_THRESHOLD {
                let a = advertised[i];
                let b = advertised[j];
                findings.push(Finding {
                    rule_id: "R03".to_string(),
                    fingerprint: make_fingerprint(
                        "R03",
                        a.file.layer,
                        Some(&a.file.rel_path),
                        &format!("jaccard:{}:{}", a.file.rel_path, b.file.rel_path),
                        jaccard_ord,
                    ),
                    severity: Severity::Warn,
                    category: Category::Collision,
                    layer: a.file.layer,
                    file: Some(a.file.rel_path.clone()),
                    range: Some(Range {
                        start_line: 1,
                        end_line: 1,
                        start_col: 1,
                        end_col: 2,
                    }),
                    related_locations: vec![RelatedLocation {
                        file: b.file.rel_path.clone(),
                        range: Some(Range {
                            start_line: 1,
                            end_line: 1,
                            start_col: 1,
                            end_col: 2,
                        }),
                        message: format!("High description overlap (Jaccard={sim:.2})"),
                    }],
                    matched_bytes: a.modeled_startup_bytes,
                    est_save_bytes: 0,
                    savings_scope: SavingsScope::None,
                    message: format!(
                        "Advertised skills '{}' and '{}' have overlapping trigger descriptions (Jaccard={sim:.2}).",
                        a.file.rel_path, b.file.rel_path
                    ),
                    suggestion: "Differentiate skill trigger descriptions or merge overlapping skills to prevent routing ambiguity.".to_string(),
                    suppressed: false,
                    byte_span: None,
                });
                jaccard_ord += 1;
            }
        }
    }
}

fn effective_skill_id(skill: &SkillArtifact, rt: Runtime) -> String {
    if rt == Runtime::OpenCode {
        return skill.folder_name.clone();
    }
    let raw = match &skill.frontmatter {
        FrontmatterState::Parsed(fm) => fm
            .scalars
            .get("name")
            .filter(|s| !s.trim().is_empty())
            .map(String::as_str)
            .unwrap_or(&skill.folder_name),
        _ => &skill.folder_name,
    };
    raw.to_ascii_lowercase()
}

fn is_cross_tool_skill_mirror(a: &str, b: &str) -> bool {
    let a_cl = a.starts_with(".claude/skills/");
    let a_ag = a.starts_with(".agents/skills/");
    let b_cl = b.starts_with(".claude/skills/");
    let b_ag = b.starts_with(".agents/skills/");
    (a_cl && b_ag) || (a_ag && b_cl)
}

fn tokenize_ascii(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|word| word.len() >= 2)
        .map(str::to_ascii_lowercase)
}

fn sorted_jaccard(a: &[u32], b: &[u32]) -> f64 {
    let mut i = 0usize;
    let mut j = 0usize;
    let mut inter = 0usize;
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => {
                inter += 1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}
