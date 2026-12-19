use std::fs;
use std::path::{Path, PathBuf};

use crate::adapter::{display_rel_path, file_name_eq_ascii, has_md_extension_ascii};
use crate::fs_safe;
use crate::include::expand_claude_imports;
use crate::model::{
    ArtifactKind, ContextIr, FrontmatterState, Layer, LoadedFile, RuleArtifact, SkillArtifact,
};
use crate::parse::frontmatter::parse_frontmatter;

use super::{ClaudeCtx, CLAUDE_MEMORY_MAX_LINES, CLAUDE_MEMORY_MAX_RAW_BYTES};

pub(super) fn scan_claude_skills_dir(
    skills_dir: &Path,
    display_base: &Path,
    boundary_root: &Path,
    layer: Layer,
    ctx: &mut ClaudeCtx<'_>,
    ir: &mut ContextIr,
) {
    if fs::symlink_metadata(skills_dir).is_err() {
        return;
    }
    let mut files = Vec::new();
    fs_safe::walk_dir_sorted_cached(
        skills_dir,
        display_base,
        4,
        ctx.walk_cache,
        &mut files,
        &mut ir.skips,
    );
    for f in files {
        if !file_name_eq_ascii(&f, "SKILL.md") {
            continue;
        }
        if !ctx.seen.insert(ctx.walk_cache.dedupe_key(&f)) {
            continue;
        }
        ir.total_discovered_candidates += 1;
        let rel = display_rel_path(&f, display_base, layer, ctx.scope);
        let read = match fs_safe::safe_read_utf8(&f, &rel, ctx.budget) {
            Ok(r) => r,
            Err(skip) => {
                ir.skips.push(skip);
                continue;
            }
        };

        let fm = parse_frontmatter(&read.content);
        let folder_name = f
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();

        // Expand @path imports inside Claude SKILL.md for R09 & R10 coverage
        let expansion = expand_claude_imports(
            &f,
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

        let (
            disable_model,
            user_invocable,
            desc_chars,
            when_chars,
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
                let uinv = data
                    .scalars
                    .get("user-invocable")
                    .map(|v| !v.eq_ignore_ascii_case("false"))
                    .unwrap_or(true);
                let desc = data
                    .scalars
                    .get("description")
                    .map(String::as_str)
                    .unwrap_or("");
                let when = data
                    .scalars
                    .get("when_to_use")
                    .map(String::as_str)
                    .unwrap_or("");
                let name_len = data
                    .scalars
                    .get("name")
                    .map(|s| s.len() as u64)
                    .unwrap_or(folder_name.len() as u64);
                let startup = if dis {
                    0
                } else {
                    name_len + desc.len() as u64 + when.len() as u64
                };
                let body_slice = read.content.get(data.body_byte_offset..).unwrap_or("");
                let body = body_slice.len() as u64;
                let blines = fs_safe::count_lines_normalized(body_slice);
                (
                    dis,
                    uinv,
                    desc.chars().count(),
                    when.chars().count(),
                    startup,
                    body,
                    blines,
                )
            }
            _ => (
                false,
                true,
                0,
                0,
                folder_name.len() as u64,
                read.content.len() as u64,
                read.line_count,
            ),
        };

        ir.skills.push(SkillArtifact {
            file: LoadedFile {
                abs_path: f.clone(),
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
            advertised: !disable_model,
            disable_model_invocation: disable_model,
            user_invocable,
            description_chars: desc_chars,
            when_to_use_chars: when_chars,
            modeled_startup_bytes: startup_bytes,
            on_demand_body_bytes: body_bytes,
            body_line_count,
            include_issues: expansion.issues,
        });

        // Recursive references/**/*.md under Claude skills
        if let Some(sdir) = f.parent() {
            let rdir = sdir.join("references");
            if fs::symlink_metadata(&rdir).is_ok() {
                let mut rfiles = Vec::new();
                fs_safe::walk_dir_sorted_cached(
                    &rdir,
                    display_base,
                    fs_safe::MAX_DEPTH,
                    ctx.walk_cache,
                    &mut rfiles,
                    &mut ir.skips,
                );
                for rf in rfiles {
                    if !has_md_extension_ascii(&rf) {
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
    }
}

pub(super) fn scan_claude_commands_dir(
    cmd_dir: &Path,
    display_base: &Path,
    boundary_root: &Path,
    layer: Layer,
    ctx: &mut ClaudeCtx<'_>,
    ir: &mut ContextIr,
) {
    if fs::symlink_metadata(cmd_dir).is_err() {
        return;
    }
    let mut files = Vec::new();
    fs_safe::walk_dir_sorted_cached(
        cmd_dir,
        display_base,
        2,
        ctx.walk_cache,
        &mut files,
        &mut ir.skips,
    );
    for p in files {
        if !has_md_extension_ascii(&p) {
            continue;
        }
        if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
            ir.claude_commands.push(stem.to_string());
        }
        if !ctx.seen.insert(ctx.walk_cache.dedupe_key(&p)) {
            continue;
        }
        ir.total_discovered_candidates += 1;
        let rel = display_rel_path(&p, display_base, layer, ctx.scope);
        match fs_safe::safe_read_utf8(&p, &rel, ctx.budget) {
            Ok(read) => {
                ir.other_files.push(LoadedFile {
                    abs_path: p,
                    rel_path: rel,
                    boundary_root: boundary_root.to_path_buf(),
                    layer,
                    kind: ArtifactKind::OtherSecurity,
                    raw_bytes_len: read.raw_bytes_len,
                    content: read.content,
                    line_count: read.line_count,
                });
            }
            Err(skip) => ir.skips.push(skip),
        }
    }
}

/// Loads Claude auto-memory `MEMORY.md` files: always loads direct `memory/MEMORY.md` and
/// filters `projects/*/memory/MEMORY.md` to the current project slug.
pub(super) fn scan_claude_auto_memory(
    user_root: &Path,
    ctx: &mut ClaudeCtx<'_>,
    ir: &mut ContextIr,
) {
    let mut mem_files = Vec::new();
    let direct = user_root.join("memory").join("MEMORY.md");
    if direct.exists() || fs::symlink_metadata(&direct).is_ok() {
        mem_files.push(direct);
    }

    let projects_dir = user_root.join("projects");
    if fs::symlink_metadata(&projects_dir).is_ok() {
        let mut walked = Vec::new();
        fs_safe::walk_dir_sorted_cached(
            &projects_dir,
            user_root,
            4,
            ctx.walk_cache,
            &mut walked,
            &mut ir.skips,
        );
        let project_memories: Vec<PathBuf> = walked
            .into_iter()
            .filter(|f| file_name_eq_ascii(f, "MEMORY.md"))
            .collect();

        if !project_memories.is_empty() {
            let expected_slugs = compute_project_slugs(ctx.project_root);
            let mut matched = Vec::new();
            for f in &project_memories {
                if let Some(slug) = extract_project_memory_slug(f, &projects_dir) {
                    if slug_matches_project(&slug, &expected_slugs) {
                        matched.push(f.clone());
                    }
                }
            }
            if !matched.is_empty() {
                mem_files.extend(matched);
            } else if ctx.user_root_override && project_memories.len() == 1 {
                // Hermetic --root single-project fixture fallback (e.g. `root/projects/demo/memory/MEMORY.md`).
                mem_files.push(project_memories[0].clone());
            } else {
                ir.unmeasured_sources
                    .push("claude_auto_memory_project_slug_unmatched".to_string());
            }
        }
    }

    for mf in mem_files {
        if !ctx.seen.insert(ctx.walk_cache.dedupe_key(&mf)) {
            continue;
        }
        ir.total_discovered_candidates += 1;
        let rel = display_rel_path(&mf, user_root, Layer::User, ctx.scope);
        let (read, raw_bytes) = match fs_safe::safe_read_utf8_with_raw(&mf, &rel, ctx.budget) {
            Ok(r) => r,
            Err(skip) => {
                ir.skips.push(skip);
                continue;
            }
        };

        let modeled_len = compute_memory_modeled_bytes(&raw_bytes);
        let was_truncated = read.raw_bytes_len > CLAUDE_MEMORY_MAX_RAW_BYTES
            || read.line_count > CLAUDE_MEMORY_MAX_LINES;
        if was_truncated {
            ir.forced_incomplete = true;
            ir.unmeasured_sources
                .push(format!("claude_memory_truncated_200L_25600B:{rel}"));
        }

        ir.rules.push(RuleArtifact {
            file: LoadedFile {
                abs_path: mf,
                rel_path: rel,
                boundary_root: user_root.to_path_buf(),
                layer: Layer::User,
                kind: ArtifactKind::Memory,
                raw_bytes_len: read.raw_bytes_len,
                content: read.content,
                line_count: read.line_count,
            },
            frontmatter: FrontmatterState::Absent,
            trigger: Some("always_on".to_string()),
            is_always_on: true,
            modeled_bytes: modeled_len,
            expanded_raw_bytes: read.raw_bytes_len,
            import_normalized_bytes: 0,
            include_issues: Vec::new(),
        });
    }
}

fn compute_project_slugs(project_root: &Path) -> Vec<String> {
    let mut slugs = Vec::new();
    let canon = fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    for p in [project_root, canon.as_path()] {
        let raw = p.to_string_lossy();
        let stripped = raw
            .strip_prefix(r"\\?\UNC\")
            .or_else(|| raw.strip_prefix(r"\\?\"))
            .unwrap_or(&raw);
        let slug: String = stripped
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        if !slug.is_empty() && !slugs.contains(&slug) {
            slugs.push(slug);
        }
    }
    slugs
}

fn extract_project_memory_slug(mem_file: &Path, projects_dir: &Path) -> Option<String> {
    let rel = mem_file.strip_prefix(projects_dir).ok()?;
    let first = rel.components().next()?;
    Some(first.as_os_str().to_string_lossy().into_owned())
}

fn slug_matches_project(slug: &str, expected_slugs: &[String]) -> bool {
    expected_slugs.iter().any(|exp| {
        #[cfg(windows)]
        {
            slug.eq_ignore_ascii_case(exp)
        }
        #[cfg(not(windows))]
        {
            slug == exp
        }
    })
}

fn compute_memory_modeled_bytes(raw_bytes: &[u8]) -> u64 {
    let mut raw_limit = raw_bytes.len().min(CLAUDE_MEMORY_MAX_RAW_BYTES as usize);
    while raw_limit > 0 && std::str::from_utf8(&raw_bytes[..raw_limit]).is_err() {
        raw_limit -= 1;
    }
    let raw_slice = std::str::from_utf8(&raw_bytes[..raw_limit]).unwrap_or("");
    let (norm, _) = fs_safe::normalize_text(raw_slice);
    let mut out = String::new();
    for (idx, line) in norm.split('\n').enumerate() {
        if idx >= CLAUDE_MEMORY_MAX_LINES {
            break;
        }
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(line);
    }
    out.len() as u64
}

pub(super) fn load_claude_mcp(
    path: &Path,
    display_base: &Path,
    boundary_root: &Path,
    layer: Layer,
    ctx: &mut ClaudeCtx<'_>,
    ir: &mut ContextIr,
) {
    if !ctx.seen.insert(ctx.walk_cache.dedupe_key(path)) {
        return;
    }
    let rel = display_rel_path(path, display_base, layer, ctx.scope);
    crate::adapter::load_mcp_servers(path, rel, boundary_root, layer, ctx.budget, ir);
}
