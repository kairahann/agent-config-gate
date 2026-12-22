mod loaders;

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use crate::adapter::{
    display_rel_path, file_name_eq_ascii, has_md_extension_ascii, AdapterRequest,
};
use crate::config::AcgConfig;
use crate::fs_safe::{self, ReadBudget, WalkCache};
use crate::include;
use crate::model::{
    ArtifactKind, ContextIr, FrontmatterState, Layer, LoadedFile, RuleArtifact, Runtime, Scope,
    SkillArtifact, SkipCode, SkipEntry,
};
use crate::parse::frontmatter::parse_frontmatter;

const ANTIGRAVITY_DOT_DIRS: [&str; 4] = [".agents", ".agent", "_agents", "_agent"];

pub(super) struct AgCtx<'a> {
    pub(super) scope: Scope,
    pub(super) no_mcp: bool,
    pub(super) cfg: &'a AcgConfig,
    pub(super) budget: &'a mut ReadBudget,
    pub(super) walk_cache: &'a mut WalkCache,
    pub(super) seen: BTreeSet<Vec<OsString>>,
}

pub fn load_antigravity(
    req: &AdapterRequest,
    cfg: &AcgConfig,
    budget: &mut ReadBudget,
    walk_cache: &mut WalkCache,
) -> ContextIr {
    load_antigravity_with_nested(req, cfg, budget, walk_cache, None)
}

pub(super) fn load_antigravity_with_nested(
    req: &AdapterRequest,
    cfg: &AcgConfig,
    budget: &mut ReadBudget,
    walk_cache: &mut WalkCache,
    pre_nested: Option<&fs_safe::NestedConfigDiscovery>,
) -> ContextIr {
    let mut ir = req.initial_context(
        Runtime::Antigravity,
        &["antigravity_mcp_doc_conflict:public_lazy_vs_installed_system_prompt"],
    );
    ir.mcp_deferred_by_default = ir.runtime_profile != "antigravity-2026.12-eager";
    let user_root = ir.user_root.clone();

    let mut ctx = AgCtx {
        scope: req.scope,
        no_mcp: req.no_mcp,
        cfg,
        budget,
        walk_cache,
        seen: BTreeSet::new(),
    };

    if matches!(req.scope, Scope::User | Scope::Effective) {
        if let Some(ref uroot) = user_root {
            if super::user_root_available(uroot, None, &mut ir.skips) {
                scan_antigravity_root(uroot, uroot, uroot, Layer::User, &mut ctx, &mut ir);
            }
            if req.user_root_override.is_none() {
                if let Some(gemini_dir) = uroot.parent() {
                    let display_base = gemini_dir.parent().unwrap_or(gemini_dir);
                    load_root_rules(
                        gemini_dir,
                        display_base,
                        gemini_dir,
                        Layer::User,
                        &mut ctx,
                        &mut ir,
                    );
                }
            }
        }
    }

    if matches!(req.scope, Scope::Project | Scope::Effective) {
        let stop_root: Option<PathBuf> = if req.scope == Scope::Project {
            Some(req.project_root.clone())
        } else if let Some(ref anc_stop) = req.ancestor_stop_root {
            match fs_safe::find_git_root(&req.project_root) {
                Some(gr) if fs_safe::is_path_within(&gr, anc_stop) => Some(gr),
                _ => Some(anc_stop.clone()),
            }
        } else if req.user_root_override.is_some() {
            Some(req.project_root.clone())
        } else {
            fs_safe::find_git_root(&req.project_root)
        };

        let mut dirs_to_scan = Vec::new();
        let mut cur = req.project_root.as_path();
        for _ in 0..=fs_safe::MAX_DEPTH {
            if stop_root.is_none() && cur.parent().is_none() {
                break;
            }
            dirs_to_scan.push(cur.to_path_buf());
            if let Some(ref sr) = stop_root {
                if cur == sr.as_path() {
                    break;
                }
            }
            match cur.parent() {
                Some(p) if p != cur => cur = p,
                _ => break,
            }
        }
        dirs_to_scan.reverse();
        for dir in dirs_to_scan {
            scan_antigravity_workspace_dir(
                &dir,
                &req.project_root,
                &dir,
                Layer::Project,
                &mut ctx,
                &mut ir,
            );
        }

        scan_nested_workspace_rules(&req.project_root, pre_nested, &mut ctx, &mut ir);
    }

    ir
}

fn load_root_rules(
    dir: &Path,
    display_base: &Path,
    boundary_root: &Path,
    layer: Layer,
    ctx: &mut AgCtx<'_>,
    ir: &mut ContextIr,
) {
    for name in ["GEMINI.md", "AGENTS.md"] {
        let p = dir.join(name);
        if fs::symlink_metadata(&p).is_ok() {
            load_rule_file(
                &p,
                display_base,
                boundary_root,
                layer,
                ArtifactKind::RuleRoot,
                ctx,
                ir,
            );
        }
    }
}

fn scan_antigravity_workspace_dir(
    dir: &Path,
    display_base: &Path,
    boundary_root: &Path,
    layer: Layer,
    ctx: &mut AgCtx<'_>,
    ir: &mut ContextIr,
) {
    load_root_rules(dir, display_base, boundary_root, layer, ctx, ir);
    for dot in ANTIGRAVITY_DOT_DIRS {
        let dot_path = dir.join(dot);
        if fs::symlink_metadata(&dot_path).is_ok() {
            if matches!(fs_safe::is_symlink_or_junction(&dot_path), Ok(true)) {
                ir.skips.push(SkipEntry::new(
                    SkipCode::SymlinkSkipped,
                    Some(display_rel_path(&dot_path, display_base, layer, ctx.scope)),
                    "Skipped symlink/junction configuration directory.",
                ));
            } else if dot_path.is_dir() {
                scan_antigravity_root(&dot_path, display_base, boundary_root, layer, ctx, ir);
            }
        }
    }
}

fn scan_antigravity_root(
    custom_root: &Path,
    display_base: &Path,
    boundary_root: &Path,
    layer: Layer,
    ctx: &mut AgCtx<'_>,
    ir: &mut ContextIr,
) {
    load_root_rules(custom_root, display_base, boundary_root, layer, ctx, ir);

    let rules_dir = custom_root.join("rules");
    if fs::symlink_metadata(&rules_dir).is_ok() {
        let mut files = Vec::new();
        fs_safe::walk_dir_sorted_cached(
            &rules_dir,
            display_base,
            fs_safe::MAX_DEPTH,
            ctx.walk_cache,
            &mut files,
            &mut ir.skips,
        );
        for f in files {
            if has_md_extension_ascii(&f) {
                load_rule_file(
                    &f,
                    display_base,
                    boundary_root,
                    layer,
                    ArtifactKind::RuleScoped,
                    ctx,
                    ir,
                );
            }
        }
    }

    let skills_dir = custom_root.join("skills");
    if fs::symlink_metadata(&skills_dir).is_ok() {
        scan_skills_dir(&skills_dir, display_base, boundary_root, layer, ctx, ir);
    }

    let mcp_path = custom_root.join("mcp_config.json");
    if !ctx.no_mcp && fs::symlink_metadata(&mcp_path).is_ok() {
        loaders::load_mcp_config(&mcp_path, display_base, boundary_root, layer, ctx, ir);
    }

    let hooks_path = custom_root.join("hooks.json");
    if fs::symlink_metadata(&hooks_path).is_ok() {
        loaders::load_json_other(
            &hooks_path,
            display_base,
            boundary_root,
            layer,
            ArtifactKind::HooksConfig,
            ctx,
            ir,
        );
    }

    for manifest_name in ["rules.json", "skills.json", "plugins.json"] {
        let mp = custom_root.join(manifest_name);
        if fs::symlink_metadata(&mp).is_ok() {
            loaders::load_manifest_file(
                &mp,
                manifest_name,
                display_base,
                boundary_root,
                layer,
                ctx,
                ir,
            );
        }
    }
}

fn scan_nested_workspace_rules(
    project_root: &Path,
    pre_nested: Option<&fs_safe::NestedConfigDiscovery>,
    ctx: &mut AgCtx<'_>,
    ir: &mut ContextIr,
) {
    let owned;
    let discovery = match pre_nested {
        Some(d) => d,
        None => {
            owned = fs_safe::discover_nested_agent_configs(project_root, false, &mut ir.skips);
            &owned
        }
    };
    for f in &discovery.files {
        if file_name_eq_ascii(f, "AGENTS.md") || file_name_eq_ascii(f, "GEMINI.md") {
            load_rule_file(
                f,
                project_root,
                project_root,
                Layer::Project,
                ArtifactKind::RuleRoot,
                ctx,
                ir,
            );
        }
    }
}

pub(super) fn load_rule_file(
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

    let fm = parse_frontmatter(&read.content);
    let (trigger, is_always_on) = match kind {
        ArtifactKind::RuleRoot => (Some("always_on".to_string()), true),
        ArtifactKind::RuleScoped => match &fm {
            FrontmatterState::Parsed(data) => {
                let trig = data.scalars.get("trigger").cloned();
                let active = trig.as_deref() == Some("always_on");
                (trig, active)
            }
            _ => (None, false),
        },
        _ => (None, false),
    };

    let expansion = include::expand_antigravity_includes(
        path,
        &rel,
        &read.content,
        read.raw_bytes_len,
        boundary_root,
        layer,
        ctx.cfg.allow_external_imports,
        ctx.budget,
    );
    ir.skips.extend(expansion.skips);
    ir.included_files.extend(expansion.loaded_files);
    ir.primary_included_depths.extend(expansion.loaded_depths);

    let modeled_bytes = read.content.len() as u64;
    ir.rules.push(RuleArtifact {
        file: LoadedFile {
            abs_path: path.to_path_buf(),
            rel_path: rel,
            boundary_root: boundary_root.to_path_buf(),
            layer,
            kind,
            raw_bytes_len: read.raw_bytes_len,
            content: read.content,
            line_count: read.line_count,
        },
        frontmatter: fm,
        trigger,
        is_always_on,
        modeled_bytes,
        expanded_raw_bytes: expansion.expanded_raw_bytes,
        import_normalized_bytes: expansion.import_normalized_bytes,
        include_issues: expansion.issues,
    });
}

pub(super) fn scan_skills_dir(
    skills_dir: &Path,
    display_base: &Path,
    boundary_root: &Path,
    layer: Layer,
    ctx: &mut AgCtx<'_>,
    ir: &mut ContextIr,
) {
    let mut files = Vec::new();
    fs_safe::walk_dir_sorted_cached(
        skills_dir,
        display_base,
        fs_safe::MAX_DEPTH,
        ctx.walk_cache,
        &mut files,
        &mut ir.skips,
    );
    let mut skill_dirs: BTreeSet<PathBuf> = BTreeSet::new();

    for f in &files {
        if !file_name_eq_ascii(f, "SKILL.md") {
            continue;
        }
        load_single_skill_file(
            f,
            display_base,
            boundary_root,
            layer,
            ctx,
            ir,
            &mut skill_dirs,
        );
    }

    if !skill_dirs.is_empty() {
        for rf in files {
            if !has_md_extension_ascii(&rf) {
                continue;
            }
            if !rf.ancestors().skip(1).any(|anc| skill_dirs.contains(anc)) {
                continue;
            }
            if !ctx.seen.insert(ctx.walk_cache.dedupe_key(&rf)) {
                continue;
            }
            ir.total_discovered_candidates += 1;
            let r_rel = display_rel_path(&rf, display_base, layer, ctx.scope);
            match fs_safe::safe_read_utf8(&rf, &r_rel, ctx.budget) {
                Ok(rr) => {
                    ir.other_files.push(LoadedFile {
                        abs_path: rf,
                        rel_path: r_rel,
                        boundary_root: boundary_root.to_path_buf(),
                        layer,
                        kind: ArtifactKind::Reference,
                        raw_bytes_len: rr.raw_bytes_len,
                        content: rr.content,
                        line_count: rr.line_count,
                    });
                }
                Err(skip) => ir.skips.push(skip),
            }
        }
    }
}

pub(super) fn load_single_skill_file(
    f: &Path,
    display_base: &Path,
    boundary_root: &Path,
    layer: Layer,
    ctx: &mut AgCtx<'_>,
    ir: &mut ContextIr,
    skill_dirs: &mut BTreeSet<PathBuf>,
) {
    if !ctx.seen.insert(ctx.walk_cache.dedupe_key(f)) {
        return;
    }
    ir.total_discovered_candidates += 1;
    let rel = display_rel_path(f, display_base, layer, ctx.scope);
    let read = match fs_safe::safe_read_utf8(f, &rel, ctx.budget) {
        Ok(r) => r,
        Err(skip) => {
            ir.skips.push(skip);
            return;
        }
    };

    let fm = parse_frontmatter(&read.content);
    let folder_name = f
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();

    let expansion = include::expand_antigravity_includes(
        f,
        &rel,
        &read.content,
        read.raw_bytes_len,
        boundary_root,
        layer,
        ctx.cfg.allow_external_imports,
        ctx.budget,
    );
    ir.skips.extend(expansion.skips);
    ir.included_files.extend(expansion.loaded_files);
    ir.primary_included_depths.extend(expansion.loaded_depths);

    let (
        advertised,
        disable_model,
        desc_chars,
        modeled_startup_bytes,
        on_demand_body_bytes,
        body_line_count,
    ) = match &fm {
        FrontmatterState::Parsed(data) => {
            let disabled = data
                .scalars
                .get("disable-model-invocation")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            let name_len = data
                .scalars
                .get("name")
                .map(|s| s.len() as u64)
                .unwrap_or(folder_name.len() as u64);
            let desc = data
                .scalars
                .get("description")
                .map(String::as_str)
                .unwrap_or("");
            let desc_len = desc.len() as u64;
            let body_slice = read.content.get(data.body_byte_offset..).unwrap_or("");
            let body_bytes = body_slice.len() as u64;
            let body_lines = fs_safe::count_lines_normalized(body_slice);
            if disabled {
                (false, true, desc.chars().count(), 0, body_bytes, body_lines)
            } else {
                (
                    true,
                    false,
                    desc.chars().count(),
                    name_len + desc_len,
                    body_bytes,
                    body_lines,
                )
            }
        }
        _ => (
            false,
            false,
            0,
            0,
            read.content.len() as u64,
            read.line_count,
        ),
    };

    if let Some(skill_dir) = f.parent() {
        skill_dirs.insert(skill_dir.join("references"));
    }

    ir.skills.push(SkillArtifact {
        file: LoadedFile {
            abs_path: f.to_path_buf(),
            rel_path: rel,
            boundary_root: boundary_root.to_path_buf(),
            layer,
            kind: ArtifactKind::Skill,
            raw_bytes_len: read.raw_bytes_len,
            content: read.content,
            line_count: read.line_count,
        },
        frontmatter: fm,
        folder_name,
        advertised,
        disable_model_invocation: disable_model,
        user_invocable: true,
        description_chars: desc_chars,
        when_to_use_chars: 0,
        modeled_startup_bytes,
        on_demand_body_bytes,
        body_line_count,
        include_issues: expansion.issues,
    });
}
