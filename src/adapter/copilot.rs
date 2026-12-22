use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::Path;

use crate::adapter::cursor::load_jsonc_mcp;
use crate::adapter::{display_rel_path, AdapterRequest};
use crate::config::AcgConfig;
use crate::fs_safe::{self, ReadBudget, WalkCache};
use crate::model::{
    ArtifactKind, ContextIr, FrontmatterState, Layer, LoadedFile, RuleArtifact, Runtime, Scope,
};
use crate::parse::frontmatter::parse_frontmatter;

/// Loads GitHub Copilot instructions and VS Code MCP config strictly from exact documented paths:
/// `.github/copilot-instructions.md`, `.github/instructions/**/*.instructions.md`, and
/// `.vscode/mcp.json` (JSONC).
///
/// Never walks `.github/` generically and never reads `.github/workflows/`.
pub fn load_copilot(
    req: &AdapterRequest,
    _cfg: &AcgConfig,
    budget: &mut ReadBudget,
    walk_cache: &mut WalkCache,
) -> ContextIr {
    let mut ir = req.initial_context(
        Runtime::Copilot,
        &[
            "copilot_ide_user_settings_unobserved",
            "copilot_mcp_tool_schemas_not_executed",
        ],
    );
    ir.mcp_deferred_by_default = false;
    let mut seen: BTreeSet<Vec<OsString>> = BTreeSet::new();

    if matches!(req.scope, Scope::User | Scope::Effective) {
        if let Some(uroot) = req.user_root_override.as_ref() {
            if super::user_root_available(uroot, None, &mut ir.skips) {
                load_copilot_instructions_dir(
                    &uroot.join("instructions"),
                    uroot,
                    Layer::User,
                    req.scope,
                    budget,
                    walk_cache,
                    &mut seen,
                    &mut ir,
                );
                let user_mcp = uroot.join("mcp.json");
                if fs::symlink_metadata(&user_mcp).is_ok() {
                    load_jsonc_mcp(
                        &user_mcp,
                        display_rel_path(&user_mcp, uroot, Layer::User, req.scope),
                        uroot,
                        Layer::User,
                        "servers",
                        budget,
                        &mut seen,
                        &mut ir,
                    );
                }
            }
        }
    }

    if matches!(req.scope, Scope::Project | Scope::Effective) {
        let gh_dir = req.project_root.join(".github");
        let gh_is_link = matches!(fs_safe::is_symlink_or_junction(&gh_dir), Ok(true));
        if gh_is_link {
            ir.skips.push(crate::model::SkipEntry::new(
                crate::model::SkipCode::SymlinkSkipped,
                Some(".github".to_string()),
                "Skipped symlink/junction .github directory.",
            ));
        } else {
            let root_instr = gh_dir.join("copilot-instructions.md");
            if fs::symlink_metadata(&root_instr).is_ok() {
                load_copilot_rule_file(
                    &root_instr,
                    &req.project_root,
                    Layer::Project,
                    req.scope,
                    true,
                    budget,
                    walk_cache,
                    &mut seen,
                    &mut ir,
                );
            }

            let instr_dir = gh_dir.join("instructions");
            if fs::symlink_metadata(&instr_dir).is_ok() {
                load_copilot_instructions_dir(
                    &instr_dir,
                    &req.project_root,
                    Layer::Project,
                    req.scope,
                    budget,
                    walk_cache,
                    &mut seen,
                    &mut ir,
                );
            }
        }

        let vscode_dir = req.project_root.join(".vscode");
        if matches!(fs_safe::is_symlink_or_junction(&vscode_dir), Ok(true)) {
            ir.skips.push(crate::model::SkipEntry::new(
                crate::model::SkipCode::SymlinkSkipped,
                Some(".vscode".to_string()),
                "Skipped symlink/junction .vscode directory.",
            ));
        } else {
            let vscode_mcp = vscode_dir.join("mcp.json");
            if fs::symlink_metadata(&vscode_mcp).is_ok() {
                load_jsonc_mcp(
                    &vscode_mcp,
                    display_rel_path(&vscode_mcp, &req.project_root, Layer::Project, req.scope),
                    &req.project_root,
                    Layer::Project,
                    "servers",
                    budget,
                    &mut seen,
                    &mut ir,
                );
            }
        }
    }

    ir
}

#[allow(clippy::too_many_arguments)]
fn load_copilot_instructions_dir(
    dir: &Path,
    boundary_root: &Path,
    layer: Layer,
    scope: Scope,
    budget: &mut ReadBudget,
    walk_cache: &mut WalkCache,
    seen: &mut BTreeSet<Vec<OsString>>,
    ir: &mut ContextIr,
) {
    if fs::symlink_metadata(dir).is_err() {
        return;
    }
    let mut files = Vec::new();
    fs_safe::walk_dir_sorted_cached(
        dir,
        boundary_root,
        fs_safe::MAX_DEPTH,
        walk_cache,
        &mut files,
        &mut ir.skips,
    );
    for path in files {
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !fname.ends_with(".instructions.md") {
            continue;
        }
        load_copilot_rule_file(
            &path,
            boundary_root,
            layer,
            scope,
            false,
            budget,
            walk_cache,
            seen,
            ir,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn load_copilot_rule_file(
    path: &Path,
    boundary_root: &Path,
    layer: Layer,
    scope: Scope,
    force_always_on: bool,
    budget: &mut ReadBudget,
    walk_cache: &mut WalkCache,
    seen: &mut BTreeSet<Vec<OsString>>,
    ir: &mut ContextIr,
) {
    let key = walk_cache.dedupe_key(path);
    if !seen.insert(key) {
        return;
    }
    ir.total_discovered_candidates += 1;
    let rel = display_rel_path(path, boundary_root, layer, scope);
    let read = match fs_safe::safe_read_utf8(path, &rel, budget) {
        Ok(r) => r,
        Err(sk) => {
            ir.skips.push(sk);
            return;
        }
    };
    let fm = parse_frontmatter(&read.content);
    let (always_on, trigger_label) = if force_always_on {
        (true, Some("always_on".to_string()))
    } else {
        classify_copilot_trigger(&fm)
    };
    let raw_bytes_len = read.raw_bytes_len;
    let file = LoadedFile {
        abs_path: path.to_path_buf(),
        rel_path: rel,
        boundary_root: boundary_root.to_path_buf(),
        layer,
        kind: if force_always_on {
            ArtifactKind::RuleRoot
        } else {
            ArtifactKind::RuleScoped
        },
        raw_bytes_len,
        content: read.content,
        line_count: read.line_count,
    };
    ir.rules.push(RuleArtifact {
        file,
        frontmatter: fm,
        trigger: trigger_label,
        is_always_on: always_on,
        modeled_bytes: if always_on { raw_bytes_len } else { 0 },
        expanded_raw_bytes: raw_bytes_len,
        import_normalized_bytes: raw_bytes_len,
        include_issues: Vec::new(),
    });
}

fn classify_copilot_trigger(fm: &FrontmatterState) -> (bool, Option<String>) {
    match fm {
        FrontmatterState::Parsed(data) => {
            let apply_to = data
                .scalars
                .get("applyTo")
                .or_else(|| data.scalars.get("applyto"))
                .map(|s| s.trim());
            match apply_to {
                None | Some("") | Some("**") | Some("**/*") | Some("*") => {
                    (true, Some("always_on".to_string()))
                }
                Some(_) => (false, Some("glob".to_string())),
            }
        }
        FrontmatterState::Absent => (true, Some("always_on".to_string())),
        _ => (false, None),
    }
}
