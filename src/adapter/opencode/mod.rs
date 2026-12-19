mod config;

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use crate::adapter::{
    display_rel_path, file_name_eq_ascii, has_md_extension_ascii, AdapterRequest,
};
use crate::config::AcgConfig;
use crate::fs_safe::{self, ReadBudget, WalkCache};
use crate::model::{
    ArtifactKind, ContextIr, FrontmatterState, Layer, LoadedFile, RuleArtifact, Runtime, Scope,
    SkillArtifact, SkipCode, SkipEntry,
};
use crate::parse::frontmatter::parse_frontmatter;
use crate::parse::glob::GlobPattern;
use crate::parse::markdown::sanitize_url;

use config::{load_opencode_config, resolve_opencode_instruction};

#[derive(Debug, Clone)]
pub(super) struct SkillPermRule {
    pub(super) pattern: GlobPattern,
    pub(super) effect: String, // "allow" | "ask" | "deny"
}

pub(super) struct InstructionEntry {
    pub(super) cfg_rel: String,
    pub(super) target: String,
    pub(super) line_no: usize,
    pub(super) layer: Layer,
    pub(super) cfg_base: PathBuf,
}

pub(super) struct ConfiguredSkillEntry {
    pub(super) cfg_rel: String,
    pub(super) target: String,
    pub(super) layer: Layer,
    pub(super) cfg_base: PathBuf,
}

pub(super) struct OcCtx<'a> {
    pub(super) scope: Scope,
    pub(super) no_mcp: bool,
    pub(super) hermetic_user_root: bool,
    pub(super) cfg: &'a AcgConfig,
    pub(super) budget: &'a mut ReadBudget,
    pub(super) walk_cache: &'a mut WalkCache,
    pub(super) seen: BTreeSet<Vec<OsString>>,
    pub(super) perm_rules: Vec<SkillPermRule>,
    pub(super) instruction_entries: Vec<InstructionEntry>,
    pub(super) configured_skills: Vec<ConfiguredSkillEntry>,
}

pub fn load_opencode(
    req: &AdapterRequest,
    cfg: &AcgConfig,
    budget: &mut ReadBudget,
    walk_cache: &mut WalkCache,
) -> ContextIr {
    let mut ir = req.initial_context(Runtime::OpenCode, &["opencode_runtime_date_env_context"]);
    let user_root = ir.user_root.clone();

    let mut ctx = OcCtx {
        scope: req.scope,
        no_mcp: req.no_mcp,
        hermetic_user_root: req.user_root_override.is_some(),
        cfg,
        budget,
        walk_cache,
        seen: BTreeSet::new(),
        perm_rules: Vec::new(),
        instruction_entries: Vec::new(),
        configured_skills: Vec::new(),
    };

    // 1. Parse OpenCode config files (user then project so project permissions override via last-match-wins)
    let readable_root = user_root.as_ref().filter(|root| {
        req.scope != Scope::Project && super::user_root_available(root, None, &mut ir.skips)
    });
    if let Some(uroot) = readable_root {
        for fname in ["opencode.json", "opencode.jsonc"] {
            let cp = uroot.join(fname);
            if cp.exists() || fs::symlink_metadata(&cp).is_ok() {
                load_opencode_config(&cp, uroot, uroot, Layer::User, &mut ctx, &mut ir);
            }
        }
    }

    let dot_opencode = req.project_root.join(".opencode");
    let dot_opencode_is_symlink = fs::symlink_metadata(&dot_opencode).is_ok()
        && matches!(fs_safe::is_symlink_or_junction(&dot_opencode), Ok(true));
    if matches!(req.scope, Scope::Project | Scope::Effective) && dot_opencode_is_symlink {
        ir.skips.push(SkipEntry::new(
            SkipCode::SymlinkSkipped,
            Some(".opencode".to_string()),
            "Skipped symlink/junction .opencode directory.",
        ));
    }

    if matches!(req.scope, Scope::Project | Scope::Effective) {
        let project_cfgs: &[&str] = if dot_opencode_is_symlink {
            &["opencode.json", "opencode.jsonc"]
        } else {
            &[
                "opencode.json",
                "opencode.jsonc",
                ".opencode/opencode.json",
                ".opencode/opencode.jsonc",
            ]
        };
        for rel_cfg in project_cfgs {
            let cp = req.project_root.join(rel_cfg);
            if cp.exists() || fs::symlink_metadata(&cp).is_ok() {
                load_opencode_config(
                    &cp,
                    &req.project_root,
                    &req.project_root,
                    Layer::Project,
                    &mut ctx,
                    &mut ir,
                );
            }
        }
    }

    // 1b. Global OpenCode rules. Upstream loads ~/.config/opencode/AGENTS.md first,
    // and falls back to ~/.claude/CLAUDE.md when no global AGENTS.md exists.
    // In hermetic --root mode only the overridden root is read (no host HOME fallback).
    if matches!(req.scope, Scope::User | Scope::Effective) {
        if let Some(ref uroot) = user_root {
            let global_agents = uroot.join("AGENTS.md");
            let agents_present =
                global_agents.exists() || fs::symlink_metadata(&global_agents).is_ok();
            if readable_root.is_some() && agents_present {
                load_opencode_rule(
                    &global_agents,
                    uroot,
                    uroot,
                    Layer::User,
                    ArtifactKind::RuleRoot,
                    &mut ctx,
                    &mut ir,
                );
            } else if !agents_present && req.user_root_override.is_none() {
                let home_dir = std::env::var_os("HOME")
                    .or_else(|| std::env::var_os("USERPROFILE"))
                    .map(PathBuf::from);
                if let Some(home) = home_dir {
                    let claude_root = home.join(".claude");
                    let claude_root_ok = match fs::symlink_metadata(&claude_root) {
                        Ok(meta) => {
                            meta.is_dir()
                                && !fs_safe::is_meta_symlink_or_junction(&claude_root, &meta)
                        }
                        Err(_) => false,
                    };
                    if claude_root_ok {
                        let fallback = claude_root.join("CLAUDE.md");
                        if fallback.exists() || fs::symlink_metadata(&fallback).is_ok() {
                            load_opencode_rule(
                                &fallback,
                                &home,
                                &claude_root,
                                Layer::User,
                                ArtifactKind::RuleRoot,
                                &mut ctx,
                                &mut ir,
                            );
                        }
                    }
                }
            }
        }
    }

    // 2. Instruction walk: AGENTS.md (with CLAUDE.md per-directory fallback) toward $HOME
    if matches!(req.scope, Scope::Project | Scope::Effective) {
        let home_dir = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from);
        let git_root =
            fs_safe::find_git_root(&req.project_root).unwrap_or_else(|| req.project_root.clone());

        let stop_dir = if req.scope == Scope::Project {
            req.project_root.clone()
        } else if let Some(ref anc_stop) = req.ancestor_stop_root {
            anc_stop.clone()
        } else if req.user_root_override.is_some() {
            req.project_root.clone()
        } else if let Some(ref home) = home_dir {
            if fs_safe::is_path_within(&req.project_root, home) {
                home.clone()
            } else {
                git_root
            }
        } else {
            git_root
        };

        let mut walk_dirs = Vec::new();
        let mut cur = req.project_root.as_path();
        for _ in 0..=fs_safe::MAX_DEPTH {
            walk_dirs.push(cur.to_path_buf());
            if cur == stop_dir.as_path() {
                break;
            }
            match cur.parent() {
                Some(p) if p != cur => cur = p,
                _ => break,
            }
        }
        walk_dirs.reverse();

        for dir in walk_dirs {
            let agents = dir.join("AGENTS.md");
            let claude_fb = dir.join("CLAUDE.md");
            if agents.exists() || fs::symlink_metadata(&agents).is_ok() {
                load_opencode_rule(
                    &agents,
                    &req.project_root,
                    &dir,
                    Layer::Project,
                    ArtifactKind::RuleRoot,
                    &mut ctx,
                    &mut ir,
                );
            } else if claude_fb.exists() || fs::symlink_metadata(&claude_fb).is_ok() {
                load_opencode_rule(
                    &claude_fb,
                    &req.project_root,
                    &dir,
                    Layer::Project,
                    ArtifactKind::RuleRoot,
                    &mut ctx,
                    &mut ir,
                );
            }
        }
    }

    // 3. Process `instructions[]` entries AFTER AGENTS.md; attach issues to `ir.config_include_issues`
    let instruction_entries = std::mem::take(&mut ctx.instruction_entries);
    for inst in instruction_entries {
        let low = inst.target.to_ascii_lowercase();
        if low.starts_with("http://") || low.starts_with("https://") {
            let clean = sanitize_url(&inst.target);
            ir.skips.push(SkipEntry::new(
                SkipCode::IncompleteRemoteInstructions,
                Some(inst.cfg_rel),
                format!("Remote instructions URL not fetched in offline mode: {clean}"),
            ));
            continue;
        }
        resolve_opencode_instruction(&inst, &mut ctx, &mut ir);
    }

    // 4. Spec-narrowed skills & agents discovery
    if let Some(uroot) = readable_root {
        scan_opencode_skills(
            &uroot.join("skills"),
            uroot,
            uroot,
            Layer::User,
            &mut ctx,
            &mut ir,
        );
        scan_opencode_agents(
            &uroot.join("agents"),
            uroot,
            uroot,
            Layer::User,
            &mut ctx,
            &mut ir,
        );
    }
    if matches!(req.scope, Scope::Project | Scope::Effective) {
        for skill_dir_rel in [".opencode/skills", ".claude/skills", ".agents/skills"] {
            if dot_opencode_is_symlink && skill_dir_rel.starts_with(".opencode/") {
                continue;
            }
            let sd = req.project_root.join(skill_dir_rel);
            if fs::symlink_metadata(&sd).is_ok() {
                scan_opencode_skills(
                    &sd,
                    &req.project_root,
                    &req.project_root,
                    Layer::Project,
                    &mut ctx,
                    &mut ir,
                );
            }
        }
        for agent_dir_rel in [".opencode/agents", "agents"] {
            if dot_opencode_is_symlink && agent_dir_rel.starts_with(".opencode/") {
                continue;
            }
            let ad = req.project_root.join(agent_dir_rel);
            if fs::symlink_metadata(&ad).is_ok() {
                scan_opencode_agents(
                    &ad,
                    &req.project_root,
                    &req.project_root,
                    Layer::Project,
                    &mut ctx,
                    &mut ir,
                );
            }
        }
    }

    // 5. Configured `skills` array entries (local dirs + remote HTTP catalog SKIP)
    let configured_skills = std::mem::take(&mut ctx.configured_skills);
    for entry in configured_skills {
        let low = entry.target.to_ascii_lowercase();
        if low.starts_with("http://") || low.starts_with("https://") {
            let clean = sanitize_url(&entry.target);
            ir.skips.push(SkipEntry::new(
                SkipCode::IncompleteRemoteInstructions,
                Some(entry.cfg_rel),
                format!("Remote skills catalog URL not fetched in offline mode: {clean}"),
            ));
            continue;
        }
        let (resolved, inside) = fs_safe::resolve_opencode_local_path(
            &entry.target,
            &entry.cfg_base,
            entry.layer == Layer::User,
            ctx.hermetic_user_root,
        );
        if crate::adapter::has_opencode_symlink_or_junction(
            &entry.target,
            &resolved,
            &entry.cfg_base,
            entry.layer == Layer::User,
            ctx.hermetic_user_root,
        ) {
            let rel = display_rel_path(&resolved, &entry.cfg_base, entry.layer, ctx.scope);
            ir.skips.push(SkipEntry::new(
                SkipCode::SymlinkSkipped,
                Some(rel),
                "Skipped symlink or directory junction in configured skills path.",
            ));
            continue;
        }
        if !inside && !ctx.cfg.allow_external_imports {
            ir.skips.push(SkipEntry::new(
                SkipCode::ExternalImportDisallowed,
                Some(entry.cfg_rel),
                "External skills path blocked unless allowExternalImports=true via --config.",
            ));
            continue;
        }
        if fs::symlink_metadata(&resolved).is_ok() {
            scan_opencode_skills(
                &resolved,
                &entry.cfg_base,
                &entry.cfg_base,
                entry.layer,
                &mut ctx,
                &mut ir,
            );
        }
    }

    ir
}

pub(super) fn load_opencode_rule(
    path: &Path,
    display_base: &Path,
    boundary_root: &Path,
    layer: Layer,
    kind: ArtifactKind,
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

    let fm = parse_frontmatter(&read.content);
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
        trigger: Some("always_on".to_string()),
        is_always_on: true,
        modeled_bytes,
        expanded_raw_bytes: read.raw_bytes_len,
        import_normalized_bytes: 0,
        include_issues: Vec::new(),
    });
}

fn scan_opencode_skills(
    skills_dir: &Path,
    display_base: &Path,
    boundary_root: &Path,
    layer: Layer,
    ctx: &mut OcCtx<'_>,
    ir: &mut ContextIr,
) {
    if fs::symlink_metadata(skills_dir).is_err() {
        return;
    }
    let mut files = Vec::new();
    fs_safe::walk_dir_sorted_cached(
        skills_dir,
        display_base,
        6,
        ctx.walk_cache,
        &mut files,
        &mut ir.skips,
    );

    for f in files {
        if !has_md_extension_ascii(&f) {
            continue;
        }
        let raw_rel_from_skills = fs_safe::normalize_rel_path(&f, skills_dir);
        let rel = display_rel_path(&f, display_base, layer, ctx.scope);

        let raw_rel_lower = raw_rel_from_skills.to_ascii_lowercase();
        if raw_rel_lower.contains("/references/") || raw_rel_lower.starts_with("references/") {
            if ctx.seen.insert(ctx.walk_cache.dedupe_key(&f)) {
                ir.total_discovered_candidates += 1;
                match fs_safe::safe_read_utf8(&f, &rel, ctx.budget) {
                    Ok(rr) => {
                        ir.other_files.push(LoadedFile {
                            abs_path: f,
                            rel_path: rel,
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
            continue;
        }

        // Spec-narrowed: only nested `SKILL.md` or direct flat `*.md` under skills_dir
        let is_nested_skill_md = file_name_eq_ascii(&f, "SKILL.md");
        let is_direct_flat_md = !raw_rel_from_skills.contains('/');
        if !is_nested_skill_md && !is_direct_flat_md {
            continue;
        }

        if !ctx.seen.insert(ctx.walk_cache.dedupe_key(&f)) {
            continue;
        }
        ir.total_discovered_candidates += 1;
        let read = match fs_safe::safe_read_utf8(&f, &rel, ctx.budget) {
            Ok(r) => r,
            Err(skip) => {
                ir.skips.push(skip);
                continue;
            }
        };

        let skill_id = opencode_skill_id(&raw_rel_from_skills);
        let fm = parse_frontmatter(&read.content);

        let denied_by_perm = resolve_skill_permission(&skill_id, &ctx.perm_rules) == "deny";
        let (
            disable_model,
            autoinvoke_false,
            has_desc,
            desc_chars,
            startup_bytes,
            body_bytes,
            body_line_count,
        ) = match &fm {
            FrontmatterState::Parsed(data) => {
                let dis = data
                    .scalars
                    .get("disable-model-invocation")
                    .map(|v| v.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                let auto_false = data
                    .metadata
                    .get("opencode/autoinvoke")
                    .map(|v| v.eq_ignore_ascii_case("false"))
                    .unwrap_or(false);
                let desc = data
                    .scalars
                    .get("description")
                    .map(String::as_str)
                    .unwrap_or("");
                let name = data.scalars.get("name").map(String::as_str).unwrap_or("");
                let hdesc = !desc.trim().is_empty();
                let body_slice = read.content.get(data.body_byte_offset..).unwrap_or("");
                let body = body_slice.len() as u64;
                let blines = fs_safe::count_lines_normalized(body_slice);
                let startup = (skill_id.len() + name.len() + desc.len()) as u64;
                (
                    dis,
                    auto_false,
                    hdesc,
                    desc.chars().count(),
                    startup,
                    body,
                    blines,
                )
            }
            _ => (
                false,
                false,
                false,
                0,
                0,
                read.content.len() as u64,
                read.line_count,
            ),
        };

        let advertised = !denied_by_perm && !disable_model && !autoinvoke_false && has_desc;

        ir.skills.push(SkillArtifact {
            file: LoadedFile {
                abs_path: f,
                rel_path: rel,
                boundary_root: boundary_root.to_path_buf(),
                layer,
                kind: ArtifactKind::Skill,
                raw_bytes_len: read.raw_bytes_len,
                content: read.content,
                line_count: read.line_count,
            },
            frontmatter: fm,
            folder_name: skill_id,
            advertised,
            disable_model_invocation: disable_model,
            user_invocable: true,
            description_chars: desc_chars,
            when_to_use_chars: 0,
            modeled_startup_bytes: if advertised { startup_bytes } else { 0 },
            on_demand_body_bytes: body_bytes,
            body_line_count,
            include_issues: Vec::new(),
        });
    }
}

fn scan_opencode_agents(
    agents_dir: &Path,
    display_base: &Path,
    boundary_root: &Path,
    layer: Layer,
    ctx: &mut OcCtx<'_>,
    ir: &mut ContextIr,
) {
    if fs::symlink_metadata(agents_dir).is_err() {
        return;
    }
    let mut files = Vec::new();
    fs_safe::walk_dir_sorted_cached(
        agents_dir,
        display_base,
        4,
        ctx.walk_cache,
        &mut files,
        &mut ir.skips,
    );
    for f in files {
        if !has_md_extension_ascii(&f) {
            continue;
        }
        if !ctx.seen.insert(ctx.walk_cache.dedupe_key(&f)) {
            continue;
        }
        ir.total_discovered_candidates += 1;
        let rel = display_rel_path(&f, display_base, layer, ctx.scope);
        match fs_safe::safe_read_utf8(&f, &rel, ctx.budget) {
            Ok(read) => {
                let fm = parse_frontmatter(&read.content);
                if let FrontmatterState::Parsed(data) = &fm {
                    let name_len = data
                        .scalars
                        .get("name")
                        .map(|s| s.len() as u64)
                        .unwrap_or(0);
                    let desc_len = data
                        .scalars
                        .get("description")
                        .map(|s| s.len() as u64)
                        .unwrap_or(0);
                    ir.agent_modeled_bytes =
                        ir.agent_modeled_bytes.saturating_add(name_len + desc_len);
                }
                ir.other_files.push(LoadedFile {
                    abs_path: f,
                    rel_path: rel,
                    boundary_root: boundary_root.to_path_buf(),
                    layer,
                    kind: ArtifactKind::Agent,
                    raw_bytes_len: read.raw_bytes_len,
                    content: read.content,
                    line_count: read.line_count,
                });
            }
            Err(skip) => ir.skips.push(skip),
        }
    }
}

fn opencode_skill_id(rel: &str) -> String {
    let lower = rel.to_ascii_lowercase();
    if lower.ends_with("/skill.md") {
        rel[..rel.len() - "/skill.md".len()].to_string()
    } else if lower.ends_with(".md") {
        rel[..rel.len() - ".md".len()].to_string()
    } else {
        rel.to_string()
    }
}

fn resolve_skill_permission(skill_id: &str, rules: &[SkillPermRule]) -> String {
    let mut effect = "allow".to_string();
    for r in rules {
        if r.pattern.is_match(skill_id) {
            effect = r.effect.clone();
        }
    }
    effect
}
