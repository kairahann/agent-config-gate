mod skills;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use crate::adapter::{
    display_rel_path, file_name_eq_ascii, has_md_extension_ascii, AdapterRequest,
};
use crate::config::AcgConfig;
use crate::fs_safe::{self, ReadBudget, WalkCache};
use crate::include::{expand_claude_imports, strip_claude_html_comments_and_fm};
use crate::model::{
    ArtifactKind, ContextIr, FrontmatterState, Layer, LoadedFile, RuleArtifact, Runtime, Scope,
    SkipCode, SkipEntry,
};
use crate::parse::frontmatter::parse_frontmatter;
use crate::parse::glob::{GlobMode, GlobPattern};
use crate::parse::json::{parse_json_config_with_empty_object, JsonMode, JsonNode};

pub const DEFAULT_CLAUDE_SKILL_DESC_CHARS: usize = 1_536;
pub const CLAUDE_MEMORY_MAX_LINES: usize = 200;
pub const CLAUDE_MEMORY_MAX_RAW_BYTES: u64 = 25_600; // 25 KiB pinned (Rev 8 §3 / P1-1)

pub(super) struct ClaudeCtx<'a> {
    pub(super) scope: Scope,
    pub(super) project_root: &'a Path,
    pub(super) user_root_override: bool,
    pub(super) cfg: &'a AcgConfig,
    pub(super) budget: &'a mut ReadBudget,
    pub(super) walk_cache: &'a mut WalkCache,
    pub(super) seen: BTreeSet<Vec<OsString>>,
    pub(super) excludes: Vec<GlobPattern>,
}

pub fn load_claude(
    req: &AdapterRequest,
    cfg: &AcgConfig,
    budget: &mut ReadBudget,
    walk_cache: &mut WalkCache,
) -> ContextIr {
    load_claude_with_nested(req, cfg, budget, walk_cache, None)
}

pub(super) fn load_claude_with_nested(
    req: &AdapterRequest,
    cfg: &AcgConfig,
    budget: &mut ReadBudget,
    walk_cache: &mut WalkCache,
    pre_nested: Option<&fs_safe::NestedConfigDiscovery>,
) -> ContextIr {
    let tool_search_disabled = if req.scope == Scope::Project {
        false
    } else {
        std::env::var("ENABLE_TOOL_SEARCH")
            .map(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "false" | "0" | "off"
                )
            })
            .unwrap_or(false)
    };

    let mut ir = req.initial_context(
        Runtime::Claude,
        &[
            "claude_managed_policy_unobserved",
            "claude_skill_listing_1pct_context_budget",
        ],
    );
    ir.mcp_deferred_by_default = !tool_search_disabled;
    let user_root = ir.user_root.clone();

    let mut ctx = ClaudeCtx {
        scope: req.scope,
        project_root: &req.project_root,
        user_root_override: req.user_root_override.is_some(),
        cfg,
        budget,
        walk_cache,
        seen: BTreeSet::new(),
        excludes: Vec::new(),
    };

    let stop_at_project = req.scope == Scope::Project
        || (req.user_root_override.is_some() && req.ancestor_stop_root.is_none());
    let git_root =
        fs_safe::find_git_root(&req.project_root).unwrap_or_else(|| req.project_root.clone());
    let repo_stop = match &req.ancestor_stop_root {
        Some(anc) if !fs_safe::is_path_within(&git_root, anc) => anc.as_path(),
        _ => git_root.as_path(),
    };
    let repo_dirs = collect_repo_dirs(&req.project_root, repo_stop, stop_at_project);

    // 1. Load settings.json files first (user, then parent dirs up to git root -> project_root)
    let readable_root = user_root.as_ref().filter(|root| {
        req.scope != Scope::Project && super::user_root_available(root, None, &mut ir.skips)
    });
    if let Some(uroot) = readable_root {
        load_claude_settings(
            &uroot.join("settings.json"),
            uroot,
            uroot,
            Layer::User,
            &mut ctx,
            &mut ir,
        );
    }
    if matches!(req.scope, Scope::Project | Scope::Effective) {
        for rdir in &repo_dirs {
            for fname in ["settings.json", "settings.local.json"] {
                load_claude_settings(
                    &rdir.join(".claude").join(fname),
                    &req.project_root,
                    rdir,
                    Layer::Project,
                    &mut ctx,
                    &mut ir,
                );
            }
        }
    }

    // 2. User layer (~/.claude/)
    if matches!(req.scope, Scope::User | Scope::Effective) {
        if let Some(ref uroot) = user_root {
            if readable_root.is_some() {
                load_claude_dir_memory_files(uroot, uroot, uroot, Layer::User, &mut ctx, &mut ir);
                scan_claude_rules_recursive(
                    &uroot.join("rules"),
                    uroot,
                    uroot,
                    Layer::User,
                    &mut ctx,
                    &mut ir,
                );
                skills::scan_claude_skills_dir(
                    &uroot.join("skills"),
                    uroot,
                    uroot,
                    Layer::User,
                    &mut ctx,
                    &mut ir,
                );
                skills::scan_claude_commands_dir(
                    &uroot.join("commands"),
                    uroot,
                    uroot,
                    Layer::User,
                    &mut ctx,
                    &mut ir,
                );
                skills::scan_claude_auto_memory(uroot, &mut ctx, &mut ir);
            }
            if !req.no_mcp && req.user_root_override.is_none() {
                if let Some(home) = uroot.parent() {
                    let cj = home.join(".claude.json");
                    if fs::symlink_metadata(&cj).is_ok() {
                        skills::load_claude_mcp(&cj, home, home, Layer::User, &mut ctx, &mut ir);
                    }
                }
            }
        }
    }

    // 3. Project layer (per-artifact stop rules per runtime spec)
    if matches!(req.scope, Scope::Project | Scope::Effective) {
        // (a) CLAUDE.md / CLAUDE.local.md / .claude/CLAUDE.md / AGENTS.md fallback walk parents except fs root
        let mut walk_dirs = Vec::new();
        let mut cur = req.project_root.as_path();
        for _ in 0..=fs_safe::MAX_DEPTH {
            if cur.parent().is_none() {
                break;
            }
            walk_dirs.push(cur.to_path_buf());
            if stop_at_project {
                break;
            }
            if req
                .ancestor_stop_root
                .as_deref()
                .is_some_and(|stop| cur == stop)
            {
                break;
            }
            match cur.parent() {
                Some(p) if p != cur => cur = p,
                _ => break,
            }
        }
        walk_dirs.reverse();
        for dir in walk_dirs {
            load_claude_dir_memory_files(
                &dir,
                &req.project_root,
                &dir,
                Layer::Project,
                &mut ctx,
                &mut ir,
            );
        }

        scan_nested_claude_md(&req.project_root, pre_nested, &mut ctx, &mut ir);

        // (b) Skills, rules, commands, .mcp.json stop at repo (git) root
        for rdir in repo_dirs {
            let dot_claude = rdir.join(".claude");
            if fs::symlink_metadata(&dot_claude).is_ok() {
                if matches!(fs_safe::is_symlink_or_junction(&dot_claude), Ok(true)) {
                    ir.skips.push(SkipEntry::new(
                        SkipCode::SymlinkSkipped,
                        Some(display_rel_path(
                            &dot_claude,
                            &req.project_root,
                            Layer::Project,
                            req.scope,
                        )),
                        "Skipped symlinked .claude directory.",
                    ));
                } else if dot_claude.is_dir() {
                    scan_claude_rules_recursive(
                        &dot_claude.join("rules"),
                        &req.project_root,
                        &rdir,
                        Layer::Project,
                        &mut ctx,
                        &mut ir,
                    );
                    skills::scan_claude_skills_dir(
                        &dot_claude.join("skills"),
                        &req.project_root,
                        &rdir,
                        Layer::Project,
                        &mut ctx,
                        &mut ir,
                    );
                    skills::scan_claude_commands_dir(
                        &dot_claude.join("commands"),
                        &req.project_root,
                        &rdir,
                        Layer::Project,
                        &mut ctx,
                        &mut ir,
                    );
                }
            }
            if !req.no_mcp {
                let mcp = rdir.join(".mcp.json");
                if fs::symlink_metadata(&mcp).is_ok() {
                    skills::load_claude_mcp(
                        &mcp,
                        &req.project_root,
                        &rdir,
                        Layer::Project,
                        &mut ctx,
                        &mut ir,
                    );
                }
            }
        }
    }

    ir
}

fn collect_repo_dirs(project_root: &Path, git_root: &Path, stop_at_project: bool) -> Vec<PathBuf> {
    let stop_root = if stop_at_project {
        project_root
    } else {
        git_root
    };
    let mut repo_dirs = Vec::new();
    let mut rcur = project_root;
    for _ in 0..=fs_safe::MAX_DEPTH {
        repo_dirs.push(rcur.to_path_buf());
        if rcur == stop_root {
            break;
        }
        match rcur.parent() {
            Some(p) if p != rcur => rcur = p,
            _ => break,
        }
    }
    repo_dirs.reverse();
    repo_dirs
}

fn load_claude_settings(
    path: &Path,
    display_base: &Path,
    boundary_root: &Path,
    layer: Layer,
    ctx: &mut ClaudeCtx<'_>,
    ir: &mut ContextIr,
) {
    if !path.exists() && fs::symlink_metadata(path).is_err() {
        return;
    }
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

    match parse_json_config_with_empty_object(&read.content, JsonMode::Strict, layer == Layer::User)
    {
        Ok(node) => {
            if let Some(obj) = node.as_object() {
                if let Some(arr) = obj.get("claudeMdExcludes").and_then(JsonNode::as_array) {
                    for item in arr {
                        if let Some(pat) = item.as_str() {
                            if let Ok(gp) = GlobPattern::compile(pat, GlobMode::Path) {
                                ctx.excludes.push(gp);
                            }
                        }
                    }
                }
                if let Some(cap) = obj
                    .get("skillListingMaxDescChars")
                    .and_then(JsonNode::as_u64)
                {
                    if cap > 0 {
                        ir.claude_skill_max_desc_chars = cap as usize;
                    }
                }
            } else {
                ir.skips.push(SkipEntry::new(
                    SkipCode::MalformedTargetJson,
                    Some(rel.clone()),
                    "Claude settings.json root must be an object.",
                ));
            }
        }
        Err(err) => {
            ir.skips.push(SkipEntry::new(
                err.kind.to_skip_code(),
                Some(rel.clone()),
                format!(
                    "Claude settings.json error at {}:{}: {}",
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
        kind: ArtifactKind::Settings,
        raw_bytes_len: read.raw_bytes_len,
        content: read.content,
        line_count: read.line_count,
    });
}

fn load_claude_dir_memory_files(
    dir: &Path,
    display_base: &Path,
    boundary_root: &Path,
    layer: Layer,
    ctx: &mut ClaudeCtx<'_>,
    ir: &mut ContextIr,
) {
    let mut found_claude_md = false;
    for candidate in [
        dir.join("CLAUDE.md"),
        dir.join("CLAUDE.local.md"),
        dir.join(".claude").join("CLAUDE.md"),
    ] {
        if fs::symlink_metadata(&candidate).is_ok() {
            found_claude_md = true;
            load_claude_rule_file(
                &candidate,
                display_base,
                boundary_root,
                layer,
                ArtifactKind::RuleRoot,
                ctx,
                ir,
            );
        }
    }
    if !found_claude_md {
        let agents_fallback = dir.join("AGENTS.md");
        if fs::symlink_metadata(&agents_fallback).is_ok() {
            load_claude_rule_file(
                &agents_fallback,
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

fn scan_nested_claude_md(
    project_root: &Path,
    pre_nested: Option<&fs_safe::NestedConfigDiscovery>,
    ctx: &mut ClaudeCtx<'_>,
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
    // Track directories that have CLAUDE.md/CLAUDE.local.md so AGENTS.md is loaded as fallback only.
    let mut dirs_with_claude: BTreeSet<PathBuf> = BTreeSet::new();
    let mut nested_agents: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    for f in &discovery.files {
        if file_name_eq_ascii(f, "CLAUDE.md") || file_name_eq_ascii(f, "CLAUDE.local.md") {
            if let Some(parent) = f.parent() {
                dirs_with_claude.insert(parent.to_path_buf());
            }
            load_claude_rule_file(
                f,
                project_root,
                project_root,
                Layer::Project,
                ArtifactKind::RuleRoot,
                ctx,
                ir,
            );
        } else if file_name_eq_ascii(f, "AGENTS.md") {
            if let Some(parent) = f.parent() {
                nested_agents.insert(parent.to_path_buf(), f.clone());
            }
        }
    }
    for (parent, agents_path) in nested_agents {
        if !dirs_with_claude.contains(&parent) {
            load_claude_rule_file(
                &agents_path,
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

fn scan_claude_rules_recursive(
    rules_dir: &Path,
    display_base: &Path,
    boundary_root: &Path,
    layer: Layer,
    ctx: &mut ClaudeCtx<'_>,
    ir: &mut ContextIr,
) {
    if fs::symlink_metadata(rules_dir).is_err() {
        return;
    }
    let mut files = Vec::new();
    fs_safe::walk_dir_sorted_cached(
        rules_dir,
        display_base,
        fs_safe::MAX_DEPTH,
        ctx.walk_cache,
        &mut files,
        &mut ir.skips,
    );
    for f in files {
        if has_md_extension_ascii(&f) {
            load_claude_rule_file(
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

fn load_claude_rule_file(
    path: &Path,
    display_base: &Path,
    boundary_root: &Path,
    layer: Layer,
    kind: ArtifactKind,
    ctx: &mut ClaudeCtx<'_>,
    ir: &mut ContextIr,
) {
    let raw_rel = fs_safe::normalize_rel_path(path, display_base);
    let abs_norm = fs_safe::normalize_slash_str(path);
    if ctx
        .excludes
        .iter()
        .any(|gp| gp.is_match(&raw_rel) || gp.is_match(&abs_norm))
    {
        return;
    }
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
    let is_path_scoped = match &fm {
        FrontmatterState::Parsed(data) => {
            data.lists
                .get("paths")
                .map(|l| !l.is_empty())
                .unwrap_or(false)
                || data
                    .scalars
                    .get("paths")
                    .map(|s| !s.is_empty())
                    .unwrap_or(false)
        }
        _ => false,
    };
    let is_always_on = kind == ArtifactKind::RuleRoot || !is_path_scoped;

    let expansion = expand_claude_imports(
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
    if expansion.hop_limit_reached {
        ir.forced_incomplete = true;
        ir.unmeasured_sources
            .push(format!("claude_import_4hop_cap:{rel}"));
    }

    let rendered_len = strip_claude_html_comments_and_fm(&read.content).len() as u64;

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
        trigger: if is_path_scoped {
            Some("paths".to_string())
        } else {
            Some("always_on".to_string())
        },
        is_always_on,
        modeled_bytes: rendered_len,
        expanded_raw_bytes: expansion.expanded_raw_bytes,
        import_normalized_bytes: expansion.import_normalized_bytes,
        include_issues: expansion.issues,
    });
}
