use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::path::Path;

use crate::adapter::{display_rel_path, AdapterRequest};
use crate::config::AcgConfig;
use crate::fs_safe::{self, ReadBudget, WalkCache};
use crate::include;
use crate::model::{ArtifactKind, ContextIr, Layer, LoadedFile, SkipCode, SkipEntry};
use crate::parse::glob::{GlobMode, GlobPattern};
use crate::parse::json::{parse_json, parse_json_config_with_empty_object, JsonMode, JsonNode};
use crate::parse::markdown::sanitize_url;

use super::{classify_security_union_file, is_scannable_artifact_ext};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum ExpandSyntax {
    AntigravityInclude,
    ClaudeImport,
    OpenCodeConfig,
    AntigravityManifest,
}

struct UnionExpandCtx<'a> {
    ir: &'a mut ContextIr,
    req: &'a AdapterRequest,
    cfg: &'a AcgConfig,
    budget: &'a mut ReadBudget,
    walk_cache: &'a mut WalkCache,
    expanded: &'a mut BTreeSet<(Vec<OsString>, ExpandSyntax)>,
    seen_exact: &'a mut BTreeSet<Vec<OsString>>,
    seen_canon: &'a mut BTreeSet<Vec<OsString>>,
    queue: VecDeque<(LoadedFile, usize)>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn expand_cross_runtime_union_references(
    ir: &mut ContextIr,
    req: &AdapterRequest,
    cfg: &AcgConfig,
    budget: &mut ReadBudget,
    walk_cache: &mut WalkCache,
    initial_depths: &BTreeMap<Vec<OsString>, usize>,
    expanded: &mut BTreeSet<(Vec<OsString>, ExpandSyntax)>,
    seen_exact: &mut BTreeSet<Vec<OsString>>,
    seen_canon: &mut BTreeSet<Vec<OsString>>,
) {
    // The FIFO owns pending files; moving them back on completion preserves
    // discovery order without cloning every file's contents for the queue.
    let mut queue = VecDeque::with_capacity(ir.security_union_files.len());
    for f in ir.security_union_files.drain(..) {
        let key = walk_cache.dedupe_key(&f.abs_path);
        let depth = initial_depths.get(&key).copied().unwrap_or(0);
        queue.push_back((f, depth));
    }

    let mut ctx = UnionExpandCtx {
        ir,
        req,
        cfg,
        budget,
        walk_cache,
        expanded,
        seen_exact,
        seen_canon,
        queue,
    };

    while let Some((f, depth)) = ctx.queue.pop_front() {
        let canon_key = ctx.walk_cache.dedupe_key(&f.abs_path);
        let low_rel = f.rel_path.to_ascii_lowercase();
        let fname = f
            .abs_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        let is_json = is_json_union_file(&f, &low_rel);

        if !is_json {
            // 1. Antigravity @[label](path) includes (any non-JSON union file not yet AG-expanded)
            if f.content.contains("@[")
                && ctx
                    .expanded
                    .insert((canon_key.clone(), ExpandSyntax::AntigravityInclude))
            {
                let exp = include::expand_antigravity_includes_from_depth(
                    &f.abs_path,
                    &f.rel_path,
                    &f.content,
                    f.raw_bytes_len,
                    &f.boundary_root,
                    f.layer,
                    ctx.cfg.allow_external_imports,
                    depth,
                    ctx.budget,
                );
                ctx.ir.skips.extend(exp.skips);
                for (loaded, child_depth) in exp.loaded_files.into_iter().zip(exp.loaded_depths) {
                    let child_key = ctx.walk_cache.dedupe_key(&loaded.abs_path);
                    ctx.expanded
                        .insert((child_key, ExpandSyntax::AntigravityInclude));
                    push_and_enqueue(&mut ctx, loaded, child_depth);
                }
            }

            // 2. Claude @import references (any non-JSON union file not yet Claude-expanded)
            if f.content.contains('@')
                && ctx
                    .expanded
                    .insert((canon_key.clone(), ExpandSyntax::ClaudeImport))
            {
                let exp = include::expand_claude_imports_from_depth(
                    &f.abs_path,
                    &f.rel_path,
                    &f.content,
                    f.raw_bytes_len,
                    &f.boundary_root,
                    f.layer,
                    ctx.cfg.allow_external_imports,
                    depth,
                    ctx.budget,
                );
                ctx.ir.skips.extend(exp.skips);
                if exp.hop_limit_reached {
                    ctx.ir.forced_incomplete = true;
                    ctx.ir
                        .unmeasured_sources
                        .push(format!("claude_import_4hop_cap:{}", f.rel_path));
                }
                for (loaded, child_depth) in exp.loaded_files.into_iter().zip(exp.loaded_depths) {
                    let child_key = ctx.walk_cache.dedupe_key(&loaded.abs_path);
                    ctx.expanded.insert((child_key, ExpandSyntax::ClaudeImport));
                    push_and_enqueue(&mut ctx, loaded, child_depth);
                }
            }
        }

        // 3. OpenCode opencode.json / opencode.jsonc (`instructions[]` + `skills`)
        if (fname == "opencode.json" || fname == "opencode.jsonc")
            && ctx
                .expanded
                .insert((canon_key.clone(), ExpandSyntax::OpenCodeConfig))
        {
            expand_opencode_union_config(&f, depth, &mut ctx);
        }

        // 4. Antigravity manifests (`rules.json`, `skills.json`, `plugins.json`)
        if matches!(
            fname.as_str(),
            "rules.json" | "skills.json" | "plugins.json"
        ) && ctx
            .expanded
            .insert((canon_key, ExpandSyntax::AntigravityManifest))
        {
            expand_antigravity_union_manifest(&f, &fname, depth, &mut ctx);
        }
        ctx.ir.security_union_files.push(f);
    }
}

fn push_and_enqueue(ctx: &mut UnionExpandCtx<'_>, loaded: LoadedFile, depth: usize) {
    let exact = fs_safe::normalize_for_containment(&loaded.abs_path);
    if ctx.seen_exact.contains(&exact) {
        return;
    }
    let canon = ctx.walk_cache.dedupe_key(&loaded.abs_path);
    if !ctx.seen_canon.insert(canon) {
        return;
    }
    ctx.seen_exact.insert(exact);
    ctx.queue.push_back((loaded, depth));
}

fn expand_opencode_union_config(cfg_file: &LoadedFile, depth: usize, ctx: &mut UnionExpandCtx<'_>) {
    let Ok(node) = parse_json(&cfg_file.content, JsonMode::Jsonc) else {
        return;
    };
    let Some(obj) = node.as_object() else {
        return;
    };
    // Match OpenCode primary adapter: resolve relative to `boundary_root` (project_root for `.opencode/opencode.json`).
    let cfg_base = cfg_file.boundary_root.clone();

    if let Some(arr) = obj.get("instructions").and_then(JsonNode::as_array) {
        for item in arr {
            let Some(entry) = item.as_str() else {
                continue;
            };
            let low = entry.to_ascii_lowercase();
            if low.starts_with("http://") || low.starts_with("https://") {
                let clean = sanitize_url(entry);
                ctx.ir.skips.push(SkipEntry::new(
                    SkipCode::IncompleteRemoteInstructions,
                    Some(cfg_file.rel_path.clone()),
                    format!("Remote instructions URL not fetched in offline mode: {clean}"),
                ));
                continue;
            }
            if depth >= include::MAX_INCLUDE_DEPTH {
                ctx.ir.skips.push(SkipEntry::new(
                    SkipCode::MaxDepthCap,
                    Some(cfg_file.rel_path.clone()),
                    format!(
                        "Exceeded include depth cap ({}) expanding OpenCode instructions at line {}.",
                        include::MAX_INCLUDE_DEPTH,
                        item.range.start_line
                    ),
                ));
                continue;
            }
            let has_glob = entry.contains('*')
                || entry.contains('?')
                || entry.contains('[')
                || entry.contains('{');
            if has_glob {
                match GlobPattern::compile(entry, GlobMode::Path) {
                    Ok(gp) => {
                        let files = fs_safe::instruction_files(
                            &cfg_base,
                            &gp,
                            ctx.walk_cache,
                            &mut ctx.ir.skips,
                        );
                        for f in files {
                            load_union_target(&f, &cfg_base, cfg_file.layer, depth + 1, ctx);
                        }
                    }
                    Err(err_msg) => {
                        ctx.ir.skips.push(SkipEntry::new(
                            SkipCode::MaxDepthCap,
                            Some(cfg_file.rel_path.clone()),
                            format!(
                                "OpenCode instruction glob at line {} exceeds parser limits: {err_msg}",
                                item.range.start_line
                            ),
                        ));
                    }
                }
                continue;
            }

            let (resolved, inside) = fs_safe::resolve_opencode_local_path(
                entry,
                &cfg_base,
                cfg_file.layer == Layer::User,
                ctx.req.user_root_override.is_some(),
            );
            if crate::adapter::has_opencode_symlink_or_junction(
                entry,
                &resolved,
                &cfg_base,
                cfg_file.layer == Layer::User,
                ctx.req.user_root_override.is_some(),
            ) {
                let rel = display_rel_path(&resolved, &cfg_base, cfg_file.layer, ctx.req.scope);
                ctx.ir.skips.push(SkipEntry::new(
                    SkipCode::SymlinkSkipped,
                    Some(rel),
                    format!(
                        "Skipped symlink or directory junction in instruction path at line {}.",
                        item.range.start_line
                    ),
                ));
                continue;
            }
            if !inside && !ctx.cfg.allow_external_imports {
                ctx.ir.skips.push(SkipEntry::new(
                    SkipCode::ExternalImportDisallowed,
                    Some(cfg_file.rel_path.clone()),
                    format!(
                        "External instruction path at line {} blocked unless allowExternalImports=true.",
                        item.range.start_line
                    ),
                ));
                continue;
            }
            if !resolved.exists() && fs::symlink_metadata(&resolved).is_err() {
                continue;
            }
            load_union_target(&resolved, &cfg_base, cfg_file.layer, depth + 1, ctx);
        }
    }

    // OpenCode configured `skills` (array of strings/{path,url} or object {paths:[], urls:[]})
    let mut skill_targets: Vec<String> = Vec::new();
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
                if let Some(t) = s {
                    skill_targets.push(t.to_string());
                }
            }
        } else if let Some(sm) = skills_node.as_object() {
            for field in ["paths", "urls"] {
                if let Some(arr) = sm.get(field).and_then(JsonNode::as_array) {
                    for item in arr {
                        if let Some(t) = item.as_str() {
                            skill_targets.push(t.to_string());
                        }
                    }
                }
            }
        }
    }

    for target in skill_targets {
        let low = target.to_ascii_lowercase();
        if low.starts_with("http://") || low.starts_with("https://") {
            let clean = sanitize_url(&target);
            ctx.ir.skips.push(SkipEntry::new(
                SkipCode::IncompleteRemoteInstructions,
                Some(cfg_file.rel_path.clone()),
                format!("Remote skills catalog URL not fetched in offline mode: {clean}"),
            ));
            continue;
        }
        if depth >= include::MAX_INCLUDE_DEPTH {
            ctx.ir.skips.push(SkipEntry::new(
                SkipCode::MaxDepthCap,
                Some(cfg_file.rel_path.clone()),
                format!(
                    "Exceeded include depth cap ({}) expanding OpenCode skills.",
                    include::MAX_INCLUDE_DEPTH
                ),
            ));
            continue;
        }
        let (resolved, inside) = fs_safe::resolve_opencode_local_path(
            &target,
            &cfg_base,
            cfg_file.layer == Layer::User,
            ctx.req.user_root_override.is_some(),
        );
        if crate::adapter::has_opencode_symlink_or_junction(
            &target,
            &resolved,
            &cfg_base,
            cfg_file.layer == Layer::User,
            ctx.req.user_root_override.is_some(),
        ) {
            let rel = display_rel_path(&resolved, &cfg_base, cfg_file.layer, ctx.req.scope);
            ctx.ir.skips.push(SkipEntry::new(
                SkipCode::SymlinkSkipped,
                Some(rel),
                "Skipped symlink/junction OpenCode skills path.",
            ));
            continue;
        }
        if !inside && !ctx.cfg.allow_external_imports {
            ctx.ir.skips.push(SkipEntry::new(
                SkipCode::ExternalImportDisallowed,
                Some(cfg_file.rel_path.clone()),
                "External skills path blocked unless allowExternalImports=true via --config.",
            ));
            continue;
        }
        if fs::symlink_metadata(&resolved).is_err() {
            continue;
        }
        if resolved.is_dir() {
            let mut files = Vec::new();
            fs_safe::walk_dir_sorted_cached(
                &resolved,
                &cfg_base,
                6,
                ctx.walk_cache,
                &mut files,
                &mut ctx.ir.skips,
            );
            for f in files {
                if is_scannable_artifact_ext(&f) {
                    load_union_target(&f, &cfg_base, cfg_file.layer, depth + 1, ctx);
                }
            }
        } else {
            load_union_target(&resolved, &cfg_base, cfg_file.layer, depth + 1, ctx);
        }
    }
}

fn expand_antigravity_union_manifest(
    manifest_file: &LoadedFile,
    _fname: &str,
    depth: usize,
    ctx: &mut UnionExpandCtx<'_>,
) {
    let Ok(node) = parse_json(&manifest_file.content, JsonMode::Strict) else {
        return;
    };
    let Some(obj) = node.as_object() else {
        return;
    };

    let has_inherits = obj
        .get("inherits")
        .and_then(JsonNode::as_array)
        .map(|a| !a.is_empty())
        .unwrap_or(false);
    if has_inherits {
        ctx.ir.skips.push(SkipEntry::new(
            SkipCode::UnsupportedManifestInherits,
            Some(manifest_file.rel_path.clone()),
            "Manifest uses 'inherits' external paths; skipped in offline static scan.",
        ));
    }

    let Some(entries) = obj.get("entries").and_then(JsonNode::as_array) else {
        return;
    };

    let mut entry_paths: Vec<String> = Vec::new();
    for ent in entries {
        let p = ent.as_str().or_else(|| {
            ent.as_object().and_then(|m| {
                m.get("path")
                    .or_else(|| m.get("file"))
                    .and_then(JsonNode::as_str)
            })
        });
        if let Some(raw) = p {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                entry_paths.push(trimmed.to_string());
            }
        }
    }

    for entry in entry_paths {
        if depth >= include::MAX_INCLUDE_DEPTH {
            ctx.ir.skips.push(SkipEntry::new(
                SkipCode::MaxDepthCap,
                Some(manifest_file.rel_path.clone()),
                format!(
                    "Exceeded include depth cap ({}) expanding manifest entries.",
                    include::MAX_INCLUDE_DEPTH
                ),
            ));
            continue;
        }
        let (resolved, inside) = fs_safe::resolve_relative_checked(
            &manifest_file.abs_path,
            &entry,
            &manifest_file.boundary_root,
        );
        if fs_safe::has_symlink_or_junction_component_within(
            &resolved,
            &manifest_file.boundary_root,
        ) {
            let rel = display_rel_path(
                &resolved,
                &manifest_file.boundary_root,
                manifest_file.layer,
                ctx.req.scope,
            );
            ctx.ir.skips.push(SkipEntry::new(
                SkipCode::SymlinkSkipped,
                Some(rel),
                "Skipped symlink/junction manifest entry.",
            ));
            continue;
        }
        if !inside && !ctx.cfg.allow_external_imports {
            ctx.ir.skips.push(SkipEntry::new(
                SkipCode::ExternalImportDisallowed,
                Some(manifest_file.rel_path.clone()),
                "Manifest entry escapes root boundary (set allowExternalImports=true via --config to opt in).",
            ));
            continue;
        }
        if fs::symlink_metadata(&resolved).is_err() {
            continue;
        }
        if resolved.is_dir() {
            let mut files = Vec::new();
            fs_safe::walk_dir_sorted_cached(
                &resolved,
                &manifest_file.boundary_root,
                fs_safe::MAX_DEPTH,
                ctx.walk_cache,
                &mut files,
                &mut ctx.ir.skips,
            );
            for f in files {
                if is_scannable_artifact_ext(&f) {
                    load_union_target(
                        &f,
                        &manifest_file.boundary_root,
                        manifest_file.layer,
                        depth + 1,
                        ctx,
                    );
                }
            }
        } else {
            load_union_target(
                &resolved,
                &manifest_file.boundary_root,
                manifest_file.layer,
                depth + 1,
                ctx,
            );
        }
    }
}

fn load_union_target(
    target: &Path,
    cfg_base: &Path,
    layer: Layer,
    depth: usize,
    ctx: &mut UnionExpandCtx<'_>,
) {
    let exact = fs_safe::normalize_for_containment(target);
    if ctx.seen_exact.contains(&exact) {
        return;
    }
    let canon = ctx.walk_cache.dedupe_key(target);
    if !ctx.seen_canon.insert(canon) {
        return;
    }
    ctx.seen_exact.insert(exact);

    let rel = display_rel_path(target, cfg_base, layer, ctx.req.scope);
    match fs_safe::safe_read_utf8(target, &rel, ctx.budget) {
        Ok(read) => {
            let kind = classify_security_union_file(target);
            let loaded = LoadedFile {
                abs_path: target.to_path_buf(),
                rel_path: rel,
                boundary_root: cfg_base.to_path_buf(),
                layer,
                kind,
                raw_bytes_len: read.raw_bytes_len,
                content: read.content,
                line_count: read.line_count,
            };
            ctx.queue.push_back((loaded, depth));
        }
        Err(skip) => ctx.ir.skips.push(skip),
    }
}

fn is_json_union_file(file: &LoadedFile, low_rel: &str) -> bool {
    low_rel.ends_with(".json")
        || low_rel.ends_with(".jsonc")
        || matches!(
            file.kind,
            ArtifactKind::McpConfig
                | ArtifactKind::HooksConfig
                | ArtifactKind::Settings
                | ArtifactKind::Manifest
        )
}

pub(super) fn validate_all_union_json_files(ir: &mut ContextIr) {
    let mut existing: BTreeSet<(SkipCode, Option<String>)> =
        ir.skips.iter().map(|s| (s.code, s.file.clone())).collect();

    for file in &ir.security_union_files {
        let low_rel = file.rel_path.to_ascii_lowercase();
        if !is_json_union_file(file, &low_rel) {
            continue;
        }
        let mode = if low_rel.ends_with(".jsonc") || low_rel.ends_with("opencode.json") {
            JsonMode::Jsonc
        } else {
            JsonMode::Strict
        };
        match parse_json_config_with_empty_object(&file.content, mode, file.layer == Layer::User) {
            Err(err) => {
                let code = err.kind.to_skip_code();
                let key = (code, Some(file.rel_path.clone()));
                if existing.insert(key) {
                    ir.skips.push(SkipEntry::new(
                        code,
                        Some(file.rel_path.clone()),
                        format!(
                            "Target JSON error at {}:{}: {}",
                            err.line, err.col, err.message
                        ),
                    ));
                }
            }
            Ok(node) => {
                if matches!(
                    file.kind,
                    ArtifactKind::McpConfig | ArtifactKind::HooksConfig | ArtifactKind::Settings
                ) && node.as_object().is_none()
                {
                    let key = (SkipCode::MalformedTargetJson, Some(file.rel_path.clone()));
                    if existing.insert(key) {
                        ir.skips.push(SkipEntry::new(
                            SkipCode::MalformedTargetJson,
                            Some(file.rel_path.clone()),
                            "Target JSON configuration root must be an object.",
                        ));
                    }
                }
            }
        }
    }
}
