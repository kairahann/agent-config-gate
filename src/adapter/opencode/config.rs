use std::fs;
use std::path::Path;

use crate::adapter::display_rel_path;
use crate::fs_safe;
use crate::model::{
    ArtifactKind, ContextIr, IncludeIssue, IncludeIssueKind, Layer, LoadedFile, SkipCode, SkipEntry,
};
use crate::parse::glob::{GlobMode, GlobPattern};
use crate::parse::json::{parse_json_config_with_empty_object, JsonMode, JsonNode};

use super::{load_opencode_rule, ConfiguredSkillEntry, InstructionEntry, OcCtx, SkillPermRule};

pub(super) fn load_opencode_config(
    path: &Path,
    display_base: &Path,
    boundary_root: &Path,
    layer: Layer,
    ctx: &mut OcCtx<'_>,
    ir: &mut ContextIr,
) {
    if !ctx.seen.insert(ctx.walk_cache.dedupe_key(path)) {
        return;
    }
    ir.total_discovered_candidates += 1;
    let rel = display_rel_path(path, display_base, layer, ctx.scope);
    let read = match fs_safe::safe_read_utf8(path, &rel, ctx.budget) {
        Ok(r) => r,
        Err(skip) => {
            ir.skips.push(skip);
            return;
        }
    };

    match parse_json_config_with_empty_object(&read.content, JsonMode::Jsonc, layer == Layer::User)
    {
        Ok(node) => {
            let Some(obj) = node.as_object() else {
                ir.skips.push(SkipEntry::new(
                    SkipCode::MalformedTargetJson,
                    Some(rel.clone()),
                    "OpenCode config root must be a JSON object.",
                ));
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
                return;
            };

            let has_v2_perms = obj.contains_key("permissions");
            let has_v1_perms = obj.contains_key("permission");
            let mcp_obj = obj.get("mcp").and_then(JsonNode::as_object);
            let has_v2_mcp = mcp_obj.map(|m| m.contains_key("servers")).unwrap_or(false);
            let has_v1_mcp = mcp_obj
                .map(|m| {
                    m.keys()
                        .any(|k| !matches!(k.as_str(), "servers" | "codemode"))
                })
                .unwrap_or(false);

            if (has_v2_perms && has_v1_perms) || (has_v2_mcp && has_v1_mcp) {
                ir.skips.push(SkipEntry::new(
                    SkipCode::MixedOpencodeV1V2Schema,
                    Some(rel.clone()),
                    "OpenCode config mixes V1 and V2 fields in the same file.",
                ));
            }

            if let Some(skill_perms) = obj
                .get("permission")
                .and_then(JsonNode::as_object)
                .and_then(|p| p.get("skill"))
                .and_then(JsonNode::as_object)
            {
                for (pat, eff_node) in skill_perms {
                    if let Some(eff) = eff_node.as_str() {
                        if let Ok(gp) = GlobPattern::compile(pat, GlobMode::Permission) {
                            ctx.perm_rules.push(SkillPermRule {
                                pattern: gp,
                                effect: eff.to_ascii_lowercase(),
                            });
                        }
                    }
                }
            }

            if let Some(arr) = obj.get("permissions").and_then(JsonNode::as_array) {
                for item in arr {
                    if let Some(pm) = item.as_object() {
                        let action = pm.get("action").and_then(JsonNode::as_str).unwrap_or("");
                        if action != "skill" && action != "*" {
                            continue;
                        }
                        let resource = pm.get("resource").and_then(JsonNode::as_str).unwrap_or("*");
                        let effect = pm
                            .get("effect")
                            .and_then(JsonNode::as_str)
                            .unwrap_or("allow");
                        if let Ok(gp) = GlobPattern::compile(resource, GlobMode::Permission) {
                            ctx.perm_rules.push(SkillPermRule {
                                pattern: gp,
                                effect: effect.to_ascii_lowercase(),
                            });
                        }
                    }
                }
            }

            if let Some(inst_arr) = obj.get("instructions").and_then(JsonNode::as_array) {
                for item in inst_arr {
                    if let Some(s) = item.as_str() {
                        ctx.instruction_entries.push(InstructionEntry {
                            cfg_rel: rel.clone(),
                            target: s.to_string(),
                            line_no: item.range.start_line,
                            layer,
                            cfg_base: boundary_root.to_path_buf(),
                        });
                    }
                }
            }

            if let Some(skills_node) = obj.get("skills") {
                if let Some(arr) = skills_node.as_array() {
                    for item in arr {
                        let s = item.as_str().or_else(|| {
                            item.as_object().and_then(|m| {
                                m.get("path")
                                    .or_else(|| m.get("url"))
                                    .and_then(JsonNode::as_str)
                            })
                        });
                        if let Some(target) = s {
                            ctx.configured_skills.push(ConfiguredSkillEntry {
                                cfg_rel: rel.clone(),
                                target: target.to_string(),
                                layer,
                                cfg_base: boundary_root.to_path_buf(),
                            });
                        }
                    }
                } else if let Some(sm) = skills_node.as_object() {
                    for field in ["paths", "urls"] {
                        if let Some(arr) = sm.get(field).and_then(JsonNode::as_array) {
                            for item in arr {
                                if let Some(target) = item.as_str() {
                                    ctx.configured_skills.push(ConfiguredSkillEntry {
                                        cfg_rel: rel.clone(),
                                        target: target.to_string(),
                                        layer,
                                        cfg_base: boundary_root.to_path_buf(),
                                    });
                                }
                            }
                        }
                    }
                }
            }

            if !ctx.no_mcp {
                if let Some(m) = mcp_obj {
                    if let Some(v2) = m.get("servers").and_then(JsonNode::as_object) {
                        let codemode = m
                            .get("codemode")
                            .and_then(JsonNode::as_bool)
                            .unwrap_or(true);
                        ir.mcp_deferred_by_default = codemode;
                        for srv in v2.values() {
                            let disabled = srv
                                .as_object()
                                .and_then(|sm| sm.get("disabled"))
                                .and_then(JsonNode::as_bool)
                                .unwrap_or(false);
                            if !disabled {
                                ir.mcp_configured_active_count += 1;
                            }
                        }
                    } else {
                        for (k, srv) in m {
                            if k == "codemode" {
                                continue;
                            }
                            let enabled = srv
                                .as_object()
                                .and_then(|sm| sm.get("enabled"))
                                .and_then(JsonNode::as_bool)
                                .unwrap_or(true);
                            if enabled {
                                ir.mcp_configured_active_count += 1;
                            }
                        }
                    }
                }
            }
        }
        Err(err) => {
            ir.skips.push(SkipEntry::new(
                err.kind.to_skip_code(),
                Some(rel.clone()),
                format!(
                    "OpenCode JSONC error at {}:{}: {}",
                    err.line, err.col, err.message
                ),
            ));
        }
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

pub(super) fn resolve_opencode_instruction(
    inst: &InstructionEntry,
    ctx: &mut OcCtx<'_>,
    ir: &mut ContextIr,
) {
    let entry = inst.target.as_str();
    let has_glob =
        entry.contains('*') || entry.contains('?') || entry.contains('[') || entry.contains('{');
    if has_glob {
        match GlobPattern::compile(entry, GlobMode::Path) {
            Ok(gp) => {
                let files =
                    fs_safe::instruction_files(&inst.cfg_base, &gp, ctx.walk_cache, &mut ir.skips);
                let matched_any = !files.is_empty();
                for f in files {
                    load_opencode_rule(
                        &f,
                        &inst.cfg_base,
                        &inst.cfg_base,
                        inst.layer,
                        ArtifactKind::RuleRoot,
                        ctx,
                        ir,
                    );
                }
                if !matched_any {
                    ir.config_include_issues.push((
                        inst.layer,
                        IncludeIssue {
                            kind: IncludeIssueKind::MissingLocal,
                            source_file: inst.cfg_rel.clone(),
                            line: inst.line_no,
                            col: 1,
                            target: entry.to_string(),
                            detail: "OpenCode instruction glob matched zero local files."
                                .to_string(),
                        },
                    ));
                }
            }
            Err(err_msg) => {
                ir.skips.push(SkipEntry::new(
                    SkipCode::MaxDepthCap,
                    Some(inst.cfg_rel.clone()),
                    format!(
                        "OpenCode instruction glob at line {} exceeds parser limits: {err_msg}",
                        inst.line_no
                    ),
                ));
            }
        }
        return;
    }

    let (resolved, inside) = fs_safe::resolve_opencode_local_path(
        entry,
        &inst.cfg_base,
        inst.layer == Layer::User,
        ctx.hermetic_user_root,
    );
    if crate::adapter::has_opencode_symlink_or_junction(
        entry,
        &resolved,
        &inst.cfg_base,
        inst.layer == Layer::User,
        ctx.hermetic_user_root,
    ) {
        let rel_display = display_rel_path(&resolved, &inst.cfg_base, inst.layer, ctx.scope);
        ir.skips.push(SkipEntry::new(
            SkipCode::SymlinkSkipped,
            Some(rel_display),
            format!(
                "Skipped symlink or directory junction in instruction path at line {}.",
                inst.line_no
            ),
        ));
        return;
    }
    if !inside && !ctx.cfg.allow_external_imports {
        ir.skips.push(SkipEntry::new(
            SkipCode::ExternalImportDisallowed,
            Some(inst.cfg_rel.clone()),
            format!(
                "External instruction path at line {} blocked unless allowExternalImports=true.",
                inst.line_no
            ),
        ));
        return;
    }

    if !resolved.exists() && fs::symlink_metadata(&resolved).is_err() {
        ir.config_include_issues.push((
            inst.layer,
            IncludeIssue {
                kind: IncludeIssueKind::MissingLocal,
                source_file: inst.cfg_rel.clone(),
                line: inst.line_no,
                col: 1,
                target: entry.to_string(),
                detail: "OpenCode instruction file does not exist.".to_string(),
            },
        ));
        return;
    }

    load_opencode_rule(
        &resolved,
        &inst.cfg_base,
        &inst.cfg_base,
        inst.layer,
        ArtifactKind::RuleRoot,
        ctx,
        ir,
    );
}
