use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::adapter::display_rel_path;
use crate::fs_safe;
use crate::model::{ArtifactKind, ContextIr, Layer, LoadedFile, SkipCode, SkipEntry};
use crate::parse::json::{parse_json_config_with_empty_object, JsonMode, JsonNode};

use super::{load_rule_file, load_single_skill_file, scan_skills_dir, AgCtx};

pub(super) fn load_mcp_config(
    path: &Path,
    display_base: &Path,
    boundary_root: &Path,
    layer: Layer,
    ctx: &mut AgCtx<'_>,
    ir: &mut ContextIr,
) {
    if !ctx.seen.insert(ctx.walk_cache.dedupe_key(path)) {
        return;
    }
    let rel = display_rel_path(path, display_base, layer, ctx.scope);
    crate::adapter::load_mcp_servers(path, rel, boundary_root, layer, ctx.budget, ir);
}

pub(super) fn load_json_other(
    path: &Path,
    display_base: &Path,
    boundary_root: &Path,
    layer: Layer,
    kind: ArtifactKind,
    ctx: &mut AgCtx<'_>,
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

    if let Err(err) =
        parse_json_config_with_empty_object(&read.content, JsonMode::Strict, layer == Layer::User)
    {
        ir.skips.push(SkipEntry::new(
            err.kind.to_skip_code(),
            Some(rel.clone()),
            format!(
                "Target JSON error at {}:{}: {}",
                err.line, err.col, err.message
            ),
        ));
    }

    ir.other_files.push(LoadedFile {
        abs_path: path.to_path_buf(),
        rel_path: rel,
        boundary_root: boundary_root.to_path_buf(),
        layer,
        kind,
        raw_bytes_len: read.raw_bytes_len,
        content: read.content,
        line_count: read.line_count,
    });
}

pub(super) fn load_manifest_file(
    path: &Path,
    manifest_name: &str,
    display_base: &Path,
    boundary_root: &Path,
    layer: Layer,
    ctx: &mut AgCtx<'_>,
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

    let mut manifest_entries: Vec<String> = Vec::new();
    match parse_json_config_with_empty_object(&read.content, JsonMode::Strict, layer == Layer::User)
    {
        Ok(node) => {
            if let Some(obj) = node.as_object() {
                let has_inherits = obj
                    .get("inherits")
                    .and_then(JsonNode::as_array)
                    .map(|a| !a.is_empty())
                    .unwrap_or(false);
                if has_inherits {
                    ir.skips.push(SkipEntry::new(
                        SkipCode::UnsupportedManifestInherits,
                        Some(rel.clone()),
                        "Manifest uses 'inherits' external paths; skipped in offline static scan.",
                    ));
                }
                if let Some(entries) = obj.get("entries").and_then(JsonNode::as_array) {
                    for ent in entries {
                        let entry_path = ent.as_str().or_else(|| {
                            ent.as_object().and_then(|m| {
                                m.get("path")
                                    .or_else(|| m.get("file"))
                                    .and_then(JsonNode::as_str)
                            })
                        });
                        if let Some(p) = entry_path {
                            if !p.trim().is_empty() {
                                manifest_entries.push(p.trim().to_string());
                            }
                        }
                    }
                }
            } else {
                ir.skips.push(SkipEntry::new(
                    SkipCode::MalformedTargetJson,
                    Some(rel.clone()),
                    "Manifest JSON root must be an object.",
                ));
            }
        }
        Err(err) => {
            ir.skips.push(SkipEntry::new(
                err.kind.to_skip_code(),
                Some(rel.clone()),
                format!(
                    "Manifest parse error at {}:{}: {}",
                    err.line, err.col, err.message
                ),
            ));
        }
    }

    ir.other_files.push(LoadedFile {
        abs_path: path.to_path_buf(),
        rel_path: rel.clone(),
        boundary_root: boundary_root.to_path_buf(),
        layer,
        kind: ArtifactKind::Manifest,
        raw_bytes_len: read.raw_bytes_len,
        content: read.content,
        line_count: read.line_count,
    });

    // 1-level local manifest entries
    let mut dummy_skill_dirs = BTreeSet::new();
    for entry in manifest_entries {
        let (resolved, inside) = fs_safe::resolve_relative_checked(path, &entry, boundary_root);
        if fs_safe::has_symlink_or_junction_component_within(&resolved, boundary_root) {
            let e_rel = display_rel_path(&resolved, display_base, layer, ctx.scope);
            ir.skips.push(SkipEntry::new(
                SkipCode::SymlinkSkipped,
                Some(e_rel),
                "Skipped symlink or directory junction in manifest entry.",
            ));
            continue;
        }
        if !inside && !ctx.cfg.allow_external_imports {
            ir.skips.push(SkipEntry::new(
                SkipCode::ExternalImportDisallowed,
                Some(rel.clone()),
                "Manifest entry escapes root boundary (set allowExternalImports=true via --config to opt in).",
            ));
            continue;
        }
        if fs::symlink_metadata(&resolved).is_err() {
            continue;
        }
        match manifest_name {
            "rules.json" => {
                if resolved.is_file() {
                    load_rule_file(
                        &resolved,
                        display_base,
                        boundary_root,
                        layer,
                        ArtifactKind::RuleScoped,
                        ctx,
                        ir,
                    );
                }
            }
            "skills.json" => {
                if resolved.is_dir() {
                    let sm = resolved.join("SKILL.md");
                    if fs::symlink_metadata(&sm).is_ok() {
                        load_single_skill_file(
                            &sm,
                            display_base,
                            boundary_root,
                            layer,
                            ctx,
                            ir,
                            &mut dummy_skill_dirs,
                        );
                    } else {
                        scan_skills_dir(&resolved, display_base, boundary_root, layer, ctx, ir);
                    }
                } else {
                    load_single_skill_file(
                        &resolved,
                        display_base,
                        boundary_root,
                        layer,
                        ctx,
                        ir,
                        &mut dummy_skill_dirs,
                    );
                }
            }
            _ => {
                if resolved.is_file() {
                    let ext = resolved
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if ext == "json" || ext == "jsonc" {
                        load_json_other(
                            &resolved,
                            display_base,
                            boundary_root,
                            layer,
                            ArtifactKind::OtherSecurity,
                            ctx,
                            ir,
                        );
                    } else if ext == "md" {
                        if !ctx.seen.insert(ctx.walk_cache.dedupe_key(&resolved)) {
                            continue;
                        }
                        ir.total_discovered_candidates += 1;
                        let e_rel = display_rel_path(&resolved, display_base, layer, ctx.scope);
                        match fs_safe::safe_read_utf8(&resolved, &e_rel, ctx.budget) {
                            Ok(er) => ir.other_files.push(LoadedFile {
                                abs_path: resolved,
                                rel_path: e_rel,
                                boundary_root: boundary_root.to_path_buf(),
                                layer,
                                kind: ArtifactKind::OtherSecurity,
                                raw_bytes_len: er.raw_bytes_len,
                                content: er.content,
                                line_count: er.line_count,
                            }),
                            Err(skip) => ir.skips.push(skip),
                        }
                    }
                }
            }
        }
    }
}
