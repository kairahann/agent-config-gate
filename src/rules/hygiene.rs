use std::fs;
use std::path::{Path, PathBuf};

use crate::config::AcgConfig;
use crate::fs_safe;
use crate::model::{
    ArtifactKind, Category, ContextIr, Finding, Layer, LoadedFile, Range, RelatedLocation,
    SavingsScope, Scope, Severity, SkipCode, SkipEntry,
};
use crate::parse::json::{parse_json, JsonMode, JsonNode};
use crate::rules::cache::RuleParseCache;
use crate::rules::make_fingerprint;

const SHELL_WRAPPER_BINS: &[&str] = &[
    "npx",
    "node",
    "bash",
    "sh",
    "zsh",
    "pwsh",
    "powershell",
    "powershell.exe",
    "cmd",
    "cmd.exe",
    "python",
    "python3",
    "uv",
    "cargo",
    "npm",
    "pnpm",
    "bun",
    "deno",
];

/// R13a: Advisory bullet/numbered constraint proxy (`> 60` info, `> 120` warn — NEVER error).
pub(crate) fn run_r13a(
    ir: &ContextIr,
    cfg: &AcgConfig,
    cache: &mut RuleParseCache<'_>,
    findings: &mut Vec<Finding>,
) {
    let mut total_bullets = 0usize;
    let mut contributors: Vec<(usize, String)> = Vec::new();

    for rule in &ir.rules {
        if !rule.is_always_on {
            continue;
        }
        let md = cache.markdown(&rule.file);
        if md.bullet_count > 0 {
            total_bullets += md.bullet_count;
            contributors.push((md.bullet_count, rule.file.rel_path.clone()));
        }
    }

    let severity = if total_bullets > cfg.budgets.r13_warn_bullets {
        Severity::Warn
    } else if total_bullets > cfg.budgets.r13_info_bullets {
        Severity::Info
    } else {
        return;
    };

    contributors.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let related: Vec<RelatedLocation> = contributors
        .into_iter()
        .take(5)
        .map(|(n, f)| RelatedLocation {
            file: f,
            range: None,
            message: format!("{n} bullet/numbered constraint items"),
        })
        .collect();

    findings.push(Finding {
        rule_id: "R13a".to_string(),
        fingerprint: make_fingerprint("R13a", Layer::Effective, None, "constraint_density_proxy", 0),
        severity,
        category: Category::Hygiene,
        layer: Layer::Effective,
        file: None,
        range: None,
        related_locations: related,
        matched_bytes: total_bullets as u64,
        est_save_bytes: 0,
        savings_scope: SavingsScope::None,
        message: format!(
            "Always-on rules contain {total_bullets} bullet/numbered items (policy-default proxy thresholds: info > {}, warn > {}).",
            cfg.budgets.r13_info_bullets, cfg.budgets.r13_warn_bullets
        ),
        suggestion: "Consolidate redundant constraints or move task-specific rules into on-demand skills.".to_string(),
        suppressed: false,
        byte_span: None,
    });
}

/// R13b: Broken explicit local hook script paths in Antigravity `hooks.json` AND Claude `settings.json`
/// (including `${CLAUDE_PROJECT_DIR}/...`). Shell wrappers emit `SKIP` (`shell_wrapper_hook`).
pub fn run_r13b(ir: &ContextIr, findings: &mut Vec<Finding>, skips: &mut Vec<SkipEntry>) {
    run_r13b_scoped(ir, Scope::Effective, false, findings, skips);
}

pub(crate) fn run_r13b_scoped(
    ir: &ContextIr,
    scope: Scope,
    no_path_probe: bool,
    findings: &mut Vec<Finding>,
    skips: &mut Vec<SkipEntry>,
) {
    for file in &ir.other_files {
        if !matches!(
            file.kind,
            ArtifactKind::HooksConfig | ArtifactKind::Settings
        ) {
            continue;
        }
        let Ok(root) = parse_json(&file.content, JsonMode::Strict) else {
            continue;
        };
        let mut commands: Vec<(String, Range)> = Vec::new();
        if file.kind == ArtifactKind::Settings {
            if let Some(hooks_node) = root.as_object().and_then(|o| o.get("hooks")) {
                collect_hook_commands(hooks_node, &mut commands);
            }
        } else {
            collect_hook_commands(&root, &mut commands);
        }

        let base_dir = file.abs_path.parent().unwrap_or(&ir.project_root);
        let allowed_user_root = if scope == Scope::Project {
            None
        } else {
            ir.user_root.as_deref()
        };
        let mut anchor_ords: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for (raw_cmd, range) in commands {
            check_hook_command(
                file,
                &raw_cmd,
                range,
                base_dir,
                &ir.project_root,
                allowed_user_root,
                scope,
                no_path_probe,
                &mut anchor_ords,
                findings,
                skips,
            );
        }
    }
}

fn collect_hook_commands(node: &JsonNode, out: &mut Vec<(String, Range)>) {
    if let Some(obj) = node.as_object() {
        if let Some(cmd_node) = obj.get("command") {
            if let Some(cmd) = cmd_node.as_str() {
                // Only treat as hook command if this object looks like a hook handler (not an MCP server with mcpServers parent)
                out.push((cmd.to_string(), cmd_node.range));
            }
        }
        for (k, v) in obj {
            if k != "mcpServers" {
                collect_hook_commands(v, out);
            }
        }
    } else if let Some(arr) = node.as_array() {
        for item in arr {
            collect_hook_commands(item, out);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_hook_command(
    file: &LoadedFile,
    raw_cmd: &str,
    range: Range,
    hook_file_dir: &Path,
    project_root: &Path,
    allowed_user_root: Option<&Path>,
    scope: Scope,
    no_path_probe: bool,
    anchor_ords: &mut std::collections::BTreeMap<String, usize>,
    findings: &mut Vec<Finding>,
    skips: &mut Vec<SkipEntry>,
) {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() {
        return;
    }
    let first_tok = extract_first_command_token(trimmed);
    let low_first = first_tok.to_ascii_lowercase();

    if SHELL_WRAPPER_BINS.contains(&low_first.as_str()) {
        skips.push(SkipEntry::new(
            SkipCode::ShellWrapperHook,
            Some(file.rel_path.clone()),
            format!("Hook command at line {} uses shell/runtime wrapper '{first_tok}'; skipped static script check.", range.start_line),
        ));
        return;
    }

    // Build candidate paths WITHOUT probing outside allowed boundaries (prevent host file-existence oracle).
    let is_home_prefixed = first_tok.starts_with("~/")
        || first_tok.starts_with("~\\")
        || first_tok.starts_with("$HOME/")
        || first_tok.starts_with("$HOME\\")
        || first_tok.starts_with("${HOME}/")
        || first_tok.starts_with("${HOME}\\");
    let is_abs = first_tok.starts_with('/')
        || (first_tok.len() >= 3
            && first_tok.as_bytes()[0].is_ascii_alphabetic()
            && first_tok.as_bytes()[1] == b':'
            && matches!(first_tok.as_bytes()[2], b'\\' | b'/'));

    let raw_candidates: Vec<PathBuf> = if let Some(rel) = first_tok
        .strip_prefix("${CLAUDE_PROJECT_DIR}/")
        .or_else(|| first_tok.strip_prefix("${CLAUDE_PROJECT_DIR}\\"))
        .or_else(|| first_tok.strip_prefix("$CLAUDE_PROJECT_DIR/"))
        .or_else(|| first_tok.strip_prefix("$CLAUDE_PROJECT_DIR\\"))
    {
        vec![project_root.join(rel)]
    } else if is_home_prefixed {
        if scope == Scope::Project || no_path_probe {
            skips.push(SkipEntry::new(
                SkipCode::ShellWrapperHook,
                Some(file.rel_path.clone()),
                format!(
                    "Hook command at line {} references a host-home path; skipped outside-project probe.",
                    range.start_line
                ),
            ));
            return;
        }
        let rel = first_tok
            .strip_prefix("~/")
            .or_else(|| first_tok.strip_prefix("~\\"))
            .or_else(|| first_tok.strip_prefix("$HOME/"))
            .or_else(|| first_tok.strip_prefix("$HOME\\"))
            .or_else(|| first_tok.strip_prefix("${HOME}/"))
            .or_else(|| first_tok.strip_prefix("${HOME}\\"))
            .unwrap_or("");
        match std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            Some(home) => vec![PathBuf::from(home).join(rel)],
            None => Vec::new(),
        }
    } else if first_tok.starts_with("./")
        || first_tok.starts_with("../")
        || first_tok.starts_with(".\\")
        || first_tok.starts_with("..\\")
    {
        vec![
            hook_file_dir.join(&first_tok),
            project_root.join(&first_tok),
        ]
    } else if is_abs {
        vec![Path::new(&first_tok).to_path_buf()]
    } else if first_tok.contains('/') || first_tok.contains('\\') {
        vec![
            project_root.join(&first_tok),
            hook_file_dir.join(&first_tok),
        ]
    } else {
        Vec::new()
    };

    if raw_candidates.is_empty() {
        skips.push(SkipEntry::new(
            SkipCode::ShellWrapperHook,
            Some(file.rel_path.clone()),
            format!(
                "Hook command at line {} is not an explicit local script path; skipped.",
                range.start_line
            ),
        ));
        return;
    }

    // Contain probes strictly to allowed roots using fs_safe symlink/junction checks and symlink_metadata.
    let mut allowed_candidates: Vec<(PathBuf, &Path)> = Vec::new();
    for cand in raw_candidates {
        if fs_safe::is_path_within(&cand, project_root) {
            allowed_candidates.push((cand, project_root));
        } else if !no_path_probe {
            if let Some(uroot) = allowed_user_root {
                if fs_safe::is_path_within(&cand, uroot) {
                    allowed_candidates.push((cand, uroot));
                }
            }
        }
    }
    if allowed_candidates.is_empty() {
        skips.push(SkipEntry::new(
            SkipCode::ShellWrapperHook,
            Some(file.rel_path.clone()),
            format!(
                "Hook command at line {} resolves outside the allowed boundary; skipped host probe.",
                range.start_line
            ),
        ));
        return;
    }

    let exists_regular = allowed_candidates.iter().any(|(p, root)| {
        if fs_safe::has_symlink_or_junction_component_within(p, root) {
            return false;
        }
        fs::symlink_metadata(p)
            .map(|m| m.is_file() && !fs_safe::is_meta_symlink_or_junction(p, &m))
            .unwrap_or(false)
    });

    if !exists_regular {
        let anchor = format!(
            "missing_hook_script:{}",
            crate::rules::hash_anchor(&first_tok)
        );
        let cur_ord = *anchor_ords.get(&anchor).unwrap_or(&0);
        anchor_ords.insert(anchor.clone(), cur_ord + 1);
        findings.push(Finding {
            rule_id: "R13b".to_string(),
            fingerprint: make_fingerprint(
                "R13b",
                file.layer,
                Some(&file.rel_path),
                &anchor,
                cur_ord,
            ),
            severity: Severity::Warn,
            category: Category::Hygiene,
            layer: file.layer,
            file: Some(file.rel_path.clone()),
            range: Some(range),
            related_locations: Vec::new(),
            matched_bytes: first_tok.len() as u64,
            est_save_bytes: 0,
            savings_scope: SavingsScope::None,
            message: format!("Configured local hook script '{first_tok}' does not exist."),
            suggestion: "Create the missing hook script or update the hook command path."
                .to_string(),
            suppressed: false,
            byte_span: None,
        });
    }
}

fn extract_first_command_token(cmd: &str) -> String {
    if let Some(rest) = cmd.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return rest[..end].to_string();
        }
    }
    if let Some(rest) = cmd.strip_prefix('\'') {
        if let Some(end) = rest.find('\'') {
            return rest[..end].to_string();
        }
    }
    cmd.split_whitespace().next().unwrap_or("").to_string()
}
