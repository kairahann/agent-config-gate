use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::Path;

use crate::adapter::{display_rel_path, AdapterRequest};
use crate::config::AcgConfig;
use crate::fs_safe::{self, ReadBudget, WalkCache};
use crate::model::{
    ArtifactKind, ContextIr, FrontmatterState, Layer, LoadedFile, RuleArtifact, Runtime, Scope,
    SkipCode, SkipEntry,
};
use crate::parse::frontmatter::parse_frontmatter;
use crate::parse::json::{parse_json_config_with_empty_object, JsonMode, JsonNode, JsonValue};

/// Loads Cursor project and user rules (`.cursorrules`, `.cursor/rules/**/*.mdc|*.md`) and MCP
/// configuration (`.cursor/mcp.json`, JSONC).
pub fn load_cursor(
    req: &AdapterRequest,
    _cfg: &AcgConfig,
    budget: &mut ReadBudget,
    walk_cache: &mut WalkCache,
) -> ContextIr {
    let mut ir = req.initial_context(
        Runtime::Cursor,
        &[
            "cursor_cloud_and_editor_settings_unobserved",
            "cursor_mcp_tool_schemas_not_executed",
        ],
    );
    ir.mcp_deferred_by_default = false;
    let mut seen: BTreeSet<Vec<OsString>> = BTreeSet::new();

    if matches!(req.scope, Scope::User | Scope::Effective) {
        if let Some(uroot) = ir.user_root.clone() {
            if super::user_root_available(&uroot, None, &mut ir.skips) {
                load_cursor_rules_dir(
                    &uroot.join("rules"),
                    &uroot,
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
                        display_rel_path(&user_mcp, &uroot, Layer::User, req.scope),
                        &uroot,
                        Layer::User,
                        "mcpServers",
                        budget,
                        &mut seen,
                        &mut ir,
                    );
                }
            }
        }
    }

    if matches!(req.scope, Scope::Project | Scope::Effective) {
        let legacy = req.project_root.join(".cursorrules");
        if fs::symlink_metadata(&legacy).is_ok() {
            load_cursor_rule_file(
                &legacy,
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

        let cursor_dir = req.project_root.join(".cursor");
        if matches!(fs_safe::is_symlink_or_junction(&cursor_dir), Ok(true)) {
            ir.skips.push(SkipEntry::new(
                SkipCode::SymlinkSkipped,
                Some(".cursor".to_string()),
                "Skipped symlink/junction .cursor directory.",
            ));
        } else {
            let rules_dir = cursor_dir.join("rules");
            if fs::symlink_metadata(&rules_dir).is_ok() {
                load_cursor_rules_dir(
                    &rules_dir,
                    &req.project_root,
                    Layer::Project,
                    req.scope,
                    budget,
                    walk_cache,
                    &mut seen,
                    &mut ir,
                );
            }

            let mcp_path = cursor_dir.join("mcp.json");
            if fs::symlink_metadata(&mcp_path).is_ok() {
                load_jsonc_mcp(
                    &mcp_path,
                    display_rel_path(&mcp_path, &req.project_root, Layer::Project, req.scope),
                    &req.project_root,
                    Layer::Project,
                    "mcpServers",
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
fn load_cursor_rules_dir(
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
        let ext_ok = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("mdc") || e.eq_ignore_ascii_case("md"));
        if !ext_ok {
            continue;
        }
        load_cursor_rule_file(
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
fn load_cursor_rule_file(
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
        classify_cursor_trigger(&fm)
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

fn classify_cursor_trigger(fm: &FrontmatterState) -> (bool, Option<String>) {
    match fm {
        FrontmatterState::Parsed(data) => {
            let always_apply = data
                .scalars
                .get("alwaysApply")
                .or_else(|| data.scalars.get("alwaysapply"))
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
            if always_apply {
                return (true, Some("always_on".to_string()));
            }
            if data.lists.contains_key("globs") || data.scalars.contains_key("globs") {
                return (false, Some("glob".to_string()));
            }
            if data.scalars.contains_key("description") {
                return (false, Some("model_decision".to_string()));
            }
            (false, Some("manual".to_string()))
        }
        _ => (false, None),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn load_jsonc_mcp(
    path: &Path,
    rel: String,
    boundary_root: &Path,
    layer: Layer,
    primary_key: &str,
    budget: &mut ReadBudget,
    seen: &mut BTreeSet<Vec<OsString>>,
    ir: &mut ContextIr,
) {
    let key = fs_safe::normalize_for_containment(path);
    if !seen.insert(key) {
        return;
    }
    ir.total_discovered_candidates += 1;
    let read = match fs_safe::safe_read_utf8(path, &rel, budget) {
        Ok(r) => r,
        Err(sk) => {
            ir.skips.push(sk);
            return;
        }
    };
    match parse_json_config_with_empty_object(&read.content, JsonMode::Jsonc, layer == Layer::User)
        .map(|n| n.value)
    {
        Ok(JsonValue::Object(obj)) => {
            let servers = obj
                .get(primary_key)
                .or_else(|| obj.get("mcpServers"))
                .or_else(|| obj.get("servers"))
                .and_then(JsonNode::as_object);
            if let Some(map) = servers {
                ir.mcp_configured_active_count += map
                    .values()
                    .filter(|srv| {
                        srv.as_object()
                            .and_then(|m| m.get("disabled"))
                            .and_then(JsonNode::as_bool)
                            != Some(true)
                    })
                    .count() as u64;
            }
        }
        Ok(_) => ir.skips.push(SkipEntry::new(
            SkipCode::MalformedTargetJson,
            Some(rel.clone()),
            "MCP config root must be a JSON object.",
        )),
        Err(err) => ir.skips.push(SkipEntry::new(
            err.kind.to_skip_code(),
            Some(rel.clone()),
            format!(
                "MCP JSONC parse error at {}:{}: {}",
                err.line, err.col, err.message
            ),
        )),
    }
    ir.other_files.push(LoadedFile {
        abs_path: path.to_path_buf(),
        rel_path: rel,
        boundary_root: boundary_root.to_path_buf(),
        layer,
        kind: ArtifactKind::McpConfig,
        raw_bytes_len: read.raw_bytes_len,
        content: read.content,
        line_count: read.line_count,
    });
}
