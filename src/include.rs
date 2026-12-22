use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::fs_safe::{self, ReadBudget};
use crate::model::{
    ArtifactKind, IncludeIssue, IncludeIssueKind, Layer, LoadedFile, SkipCode, SkipEntry,
};
use crate::parse::frontmatter::parse_frontmatter;
use crate::parse::markdown::{sanitize_url, scan_markdown};

pub const MAX_INCLUDE_DEPTH: usize = 16;
pub const CLAUDE_MAX_IMPORT_HOPS: usize = 4;
pub const MAX_EXPANDED_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct IncludeExpansion {
    pub expanded_raw_bytes: u64,
    pub import_normalized_bytes: u64,
    pub issues: Vec<IncludeIssue>,
    pub skips: Vec<SkipEntry>,
    pub loaded_files: Vec<LoadedFile>,
    pub loaded_depths: Vec<usize>,
    pub hop_limit_reached: bool,
}

fn is_remote_url(target: &str) -> bool {
    let low = target.to_ascii_lowercase();
    low.starts_with("http://") || low.starts_with("https://")
}

struct IncludeCtx<'a> {
    boundary_root: &'a Path,
    layer: Layer,
    allow_external: bool,
    stack: Vec<PathBuf>,
    /// Canonical path -> `(raw_bytes_len, modeled_normalized_bytes)` for repeated include accounting
    /// without re-reading disk or duplicating `loaded_files`.
    visited_sizes: BTreeMap<PathBuf, (u64, u64)>,
}

/// Expands Antigravity `@[label](path)` includes locally with canonical cycle detection,
/// per-occurrence byte accounting (for R12a), remote-URL SKIP, and R09 target collection.
#[allow(clippy::too_many_arguments)]
pub fn expand_antigravity_includes(
    root_file: &Path,
    root_rel: &str,
    root_content: &str,
    root_raw_bytes: u64,
    boundary_root: &Path,
    layer: Layer,
    allow_external: bool,
    budget: &mut ReadBudget,
) -> IncludeExpansion {
    expand_antigravity_includes_from_depth(
        root_file,
        root_rel,
        root_content,
        root_raw_bytes,
        boundary_root,
        layer,
        allow_external,
        0,
        budget,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn expand_antigravity_includes_from_depth(
    root_file: &Path,
    root_rel: &str,
    root_content: &str,
    root_raw_bytes: u64,
    boundary_root: &Path,
    layer: Layer,
    allow_external: bool,
    initial_depth: usize,
    budget: &mut ReadBudget,
) -> IncludeExpansion {
    let mut out = IncludeExpansion {
        expanded_raw_bytes: root_raw_bytes,
        ..IncludeExpansion::default()
    };
    if !root_content.contains("@[") {
        return out;
    }

    let root_canon = fs::canonicalize(root_file).unwrap_or_else(|_| root_file.to_path_buf());
    let mut ctx = IncludeCtx {
        boundary_root,
        layer,
        allow_external,
        stack: vec![root_canon.clone()],
        visited_sizes: BTreeMap::new(),
    };
    ctx.visited_sizes
        .insert(root_canon, (root_raw_bytes, root_content.len() as u64));

    expand_recursive(
        root_file,
        root_rel,
        root_content,
        initial_depth,
        &mut ctx,
        budget,
        &mut out,
    );
    out
}

fn expand_recursive(
    current_file: &Path,
    current_rel: &str,
    current_content: &str,
    depth: usize,
    ctx: &mut IncludeCtx<'_>,
    budget: &mut ReadBudget,
    out: &mut IncludeExpansion,
) {
    let fm_end = match parse_frontmatter(current_content) {
        crate::model::FrontmatterState::Parsed(fm) => fm.end_line,
        _ => 0,
    };
    let md = scan_markdown(current_content, fm_end);

    for inc in md.antigravity_includes {
        if is_remote_url(&inc.target) {
            let clean = sanitize_url(&inc.target);
            out.skips.push(SkipEntry::new(
                SkipCode::IncompleteRemoteInstructions,
                Some(current_rel.to_string()),
                format!(
                    "Remote include URL at line {} not fetched in offline mode: {clean}",
                    inc.line
                ),
            ));
            continue;
        }
        if depth >= MAX_INCLUDE_DEPTH {
            out.issues.push(IncludeIssue {
                kind: IncludeIssueKind::CapReached,
                source_file: current_rel.to_string(),
                line: inc.line,
                col: inc.col,
                target: inc.target,
                detail: format!("Exceeded include depth cap ({MAX_INCLUDE_DEPTH})."),
            });
            out.skips.push(SkipEntry::new(
                SkipCode::MaxDepthCap,
                Some(current_rel.to_string()),
                format!(
                    "Exceeded include depth cap ({MAX_INCLUDE_DEPTH}) at line {}.",
                    inc.line
                ),
            ));
            continue;
        }

        let (resolved, inside) =
            fs_safe::resolve_relative_checked(current_file, &inc.target, ctx.boundary_root);
        if fs_safe::has_symlink_or_junction_component_within(&resolved, ctx.boundary_root) {
            let rel_display = fs_safe::normalize_rel_path(&resolved, ctx.boundary_root);
            out.skips.push(SkipEntry::new(
                SkipCode::SymlinkSkipped,
                Some(rel_display),
                "Skipped symlink or directory junction in include path.",
            ));
            continue;
        }
        if !inside && !ctx.allow_external {
            out.issues.push(IncludeIssue {
                kind: IncludeIssueKind::ExternalDisallowed,
                source_file: current_rel.to_string(),
                line: inc.line,
                col: inc.col,
                target: inc.target,
                detail:
                    "Include target escapes project root (set allowExternalImports=true via --config to opt in)."
                        .to_string(),
            });
            out.skips.push(SkipEntry::new(
                SkipCode::ExternalImportDisallowed,
                Some(current_rel.to_string()),
                format!("External include target blocked at line {}.", inc.line),
            ));
            continue;
        }

        if !resolved.exists() {
            out.issues.push(IncludeIssue {
                kind: IncludeIssueKind::MissingLocal,
                source_file: current_rel.to_string(),
                line: inc.line,
                col: inc.col,
                target: inc.target,
                detail: "Included local file does not exist.".to_string(),
            });
            continue;
        }

        let canon = fs::canonicalize(&resolved).unwrap_or_else(|_| resolved.clone());
        if ctx.stack.contains(&canon) {
            out.issues.push(IncludeIssue {
                kind: IncludeIssueKind::Cycle,
                source_file: current_rel.to_string(),
                line: inc.line,
                col: inc.col,
                target: inc.target,
                detail: "Cyclic include detected across canonical file stack.".to_string(),
            });
            continue;
        }

        // Count repeated non-cyclic includes per occurrence (full subtree bytes)
        if let Some(&(raw_b, norm_b)) = ctx.visited_sizes.get(&canon) {
            if out.expanded_raw_bytes.saturating_add(raw_b) > MAX_EXPANDED_BYTES {
                out.issues.push(IncludeIssue {
                    kind: IncludeIssueKind::CapReached,
                    source_file: current_rel.to_string(),
                    line: inc.line,
                    col: inc.col,
                    target: inc.target,
                    detail: format!("Expanded include size exceeds cap ({MAX_EXPANDED_BYTES} B)."),
                });
                out.skips.push(SkipEntry::new(
                    SkipCode::MaxTotalBytesCap,
                    Some(current_rel.to_string()),
                    format!(
                        "Expanded include size exceeds cap ({MAX_EXPANDED_BYTES} B) at line {}.",
                        inc.line
                    ),
                ));
            } else {
                out.expanded_raw_bytes = out.expanded_raw_bytes.saturating_add(raw_b);
                out.import_normalized_bytes = out.import_normalized_bytes.saturating_add(norm_b);
            }
            continue;
        }

        let rel_display = fs_safe::normalize_rel_path(&resolved, ctx.boundary_root);
        match fs_safe::safe_read_utf8(&resolved, &rel_display, budget) {
            Ok(read) => {
                if out.expanded_raw_bytes.saturating_add(read.raw_bytes_len) > MAX_EXPANDED_BYTES {
                    out.issues.push(IncludeIssue {
                        kind: IncludeIssueKind::CapReached,
                        source_file: current_rel.to_string(),
                        line: inc.line,
                        col: inc.col,
                        target: inc.target,
                        detail: format!(
                            "Expanded include size exceeds cap ({MAX_EXPANDED_BYTES} B)."
                        ),
                    });
                    out.skips.push(SkipEntry::new(
                        SkipCode::MaxTotalBytesCap,
                        Some(current_rel.to_string()),
                        format!(
                            "Expanded include size exceeds cap ({MAX_EXPANDED_BYTES} B) at line {}.",
                            inc.line
                        ),
                    ));
                    continue;
                }
                let before_raw = out.expanded_raw_bytes;
                let before_norm = out.import_normalized_bytes;
                let norm_len = read.content.len() as u64;
                ctx.visited_sizes
                    .insert(canon.clone(), (read.raw_bytes_len, norm_len));
                out.expanded_raw_bytes = out.expanded_raw_bytes.saturating_add(read.raw_bytes_len);
                out.import_normalized_bytes = out.import_normalized_bytes.saturating_add(norm_len);

                let target_content = read.content;
                out.loaded_files.push(LoadedFile {
                    abs_path: resolved.clone(),
                    rel_path: rel_display.clone(),
                    boundary_root: ctx.boundary_root.to_path_buf(),
                    layer: ctx.layer,
                    kind: ArtifactKind::OtherSecurity,
                    raw_bytes_len: read.raw_bytes_len,
                    content: target_content.clone(),
                    line_count: read.line_count,
                });
                out.loaded_depths.push(depth + 1);

                ctx.stack.push(canon.clone());
                expand_recursive(
                    &resolved,
                    &rel_display,
                    &target_content,
                    depth + 1,
                    ctx,
                    budget,
                    out,
                );
                ctx.stack.pop();
                let subtree_raw = out.expanded_raw_bytes.saturating_sub(before_raw);
                let subtree_norm = out.import_normalized_bytes.saturating_sub(before_norm);
                ctx.visited_sizes.insert(canon, (subtree_raw, subtree_norm));
            }
            Err(skip) => {
                out.skips.push(skip);
            }
        }
    }
}

fn is_explicit_claude_import_path(target: &str, target_path: &Path) -> bool {
    if target.starts_with("./")
        || target.starts_with("../")
        || target.starts_with('/')
        || target.starts_with("~/")
        || target.starts_with('.')
        || target.contains(' ')
        || target.contains('.')
    {
        return true;
    }
    let slash_count = target.bytes().filter(|&b| b == b'/').count();
    if slash_count >= 2 {
        return true;
    }
    slash_count >= 1 && target_path.parent().is_some_and(Path::is_dir)
}

/// Expands Claude Code `@path` imports recursively up to 4 hops (`CLAUDE_MAX_IMPORT_HOPS`),
/// skipping code spans, fences, and HTML comments, checking cycles and external-root policy,
/// and preserving raw target files for R09 scanning.
#[allow(clippy::too_many_arguments)]
pub fn expand_claude_imports(
    root_file: &Path,
    root_rel: &str,
    root_content: &str,
    root_raw_bytes: u64,
    boundary_root: &Path,
    layer: Layer,
    allow_external: bool,
    budget: &mut ReadBudget,
) -> IncludeExpansion {
    expand_claude_imports_from_depth(
        root_file,
        root_rel,
        root_content,
        root_raw_bytes,
        boundary_root,
        layer,
        allow_external,
        0,
        budget,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn expand_claude_imports_from_depth(
    root_file: &Path,
    root_rel: &str,
    root_content: &str,
    root_raw_bytes: u64,
    boundary_root: &Path,
    layer: Layer,
    allow_external: bool,
    initial_depth: usize,
    budget: &mut ReadBudget,
) -> IncludeExpansion {
    let mut out = IncludeExpansion {
        expanded_raw_bytes: root_raw_bytes,
        ..IncludeExpansion::default()
    };
    if !root_content.contains('@') {
        return out;
    }

    let root_canon = fs::canonicalize(root_file).unwrap_or_else(|_| root_file.to_path_buf());
    let mut ctx = IncludeCtx {
        boundary_root,
        layer,
        allow_external,
        stack: vec![root_canon.clone()],
        visited_sizes: BTreeMap::new(),
    };
    ctx.visited_sizes
        .insert(root_canon, (root_raw_bytes, root_content.len() as u64));

    expand_claude_recursive(
        root_file,
        root_rel,
        root_content,
        initial_depth,
        0,
        &mut ctx,
        budget,
        &mut out,
    );
    out
}

#[allow(clippy::too_many_arguments)]
fn expand_claude_recursive(
    current_file: &Path,
    current_rel: &str,
    current_content: &str,
    total_depth: usize,
    claude_hop: usize,
    ctx: &mut IncludeCtx<'_>,
    budget: &mut ReadBudget,
    out: &mut IncludeExpansion,
) {
    let fm_end = match parse_frontmatter(current_content) {
        crate::model::FrontmatterState::Parsed(fm) => fm.end_line,
        _ => 0,
    };
    let md = scan_markdown(current_content, fm_end);

    for inc in md.claude_imports {
        if is_remote_url(&inc.target) {
            let clean = sanitize_url(&inc.target);
            out.skips.push(SkipEntry::new(
                SkipCode::IncompleteRemoteInstructions,
                Some(current_rel.to_string()),
                format!(
                    "Remote @import URL at line {} not fetched in offline mode: {clean}",
                    inc.line
                ),
            ));
            continue;
        }
        if total_depth >= MAX_INCLUDE_DEPTH {
            out.issues.push(IncludeIssue {
                kind: IncludeIssueKind::CapReached,
                source_file: current_rel.to_string(),
                line: inc.line,
                col: inc.col,
                target: inc.target,
                detail: format!("Exceeded include depth cap ({MAX_INCLUDE_DEPTH})."),
            });
            out.skips.push(SkipEntry::new(
                SkipCode::MaxDepthCap,
                Some(current_rel.to_string()),
                format!(
                    "Exceeded include depth cap ({MAX_INCLUDE_DEPTH}) at line {}.",
                    inc.line
                ),
            ));
            continue;
        }
        // Claude Code itself stops expanding @imports past 4 recursive hops (runtime cutoff, not an acg cap).
        if claude_hop >= CLAUDE_MAX_IMPORT_HOPS {
            out.hop_limit_reached = true;
            continue;
        }

        let target_path = if let Some(rest) = inc.target.strip_prefix("~/") {
            if !ctx.allow_external {
                out.issues.push(IncludeIssue {
                    kind: IncludeIssueKind::ExternalDisallowed,
                    source_file: current_rel.to_string(),
                    line: inc.line,
                    col: inc.col,
                    target: inc.target,
                    detail: "Home-relative @import blocked unless allowExternalImports=true."
                        .to_string(),
                });
                out.skips.push(SkipEntry::new(
                    SkipCode::ExternalImportDisallowed,
                    Some(current_rel.to_string()),
                    format!("External include target blocked at line {}.", inc.line),
                ));
                continue;
            }
            let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
            else {
                continue;
            };
            PathBuf::from(home).join(rest)
        } else {
            let (resolved, inside) =
                fs_safe::resolve_relative_checked(current_file, &inc.target, ctx.boundary_root);
            if fs_safe::has_symlink_or_junction_component_within(&resolved, ctx.boundary_root) {
                let rel_display = fs_safe::normalize_rel_path(&resolved, ctx.boundary_root);
                out.skips.push(SkipEntry::new(
                    SkipCode::SymlinkSkipped,
                    Some(rel_display),
                    "Skipped symlink or directory junction in @import path.",
                ));
                continue;
            }
            if !inside && !ctx.allow_external {
                out.issues.push(IncludeIssue {
                    kind: IncludeIssueKind::ExternalDisallowed,
                    source_file: current_rel.to_string(),
                    line: inc.line,
                    col: inc.col,
                    target: inc.target,
                    detail: "External @import escapes project root (set allowExternalImports=true via --config to opt in).".to_string(),
                });
                out.skips.push(SkipEntry::new(
                    SkipCode::ExternalImportDisallowed,
                    Some(current_rel.to_string()),
                    format!("External include target blocked at line {}.", inc.line),
                ));
                continue;
            }
            resolved
        };

        if !target_path.exists() {
            if is_explicit_claude_import_path(&inc.target, &target_path) {
                out.issues.push(IncludeIssue {
                    kind: IncludeIssueKind::MissingLocal,
                    source_file: current_rel.to_string(),
                    line: inc.line,
                    col: inc.col,
                    target: inc.target,
                    detail: "Claude @import target file does not exist.".to_string(),
                });
            }
            continue;
        }

        let canon = fs::canonicalize(&target_path).unwrap_or_else(|_| target_path.clone());
        if ctx.stack.contains(&canon) {
            out.issues.push(IncludeIssue {
                kind: IncludeIssueKind::Cycle,
                source_file: current_rel.to_string(),
                line: inc.line,
                col: inc.col,
                target: inc.target,
                detail: "Cyclic Claude @import detected.".to_string(),
            });
            continue;
        }
        if let Some(&(raw_b, norm_b)) = ctx.visited_sizes.get(&canon) {
            if out.expanded_raw_bytes.saturating_add(raw_b) > MAX_EXPANDED_BYTES {
                out.issues.push(IncludeIssue {
                    kind: IncludeIssueKind::CapReached,
                    source_file: current_rel.to_string(),
                    line: inc.line,
                    col: inc.col,
                    target: inc.target,
                    detail: format!(
                        "Expanded Claude @import size exceeds cap ({MAX_EXPANDED_BYTES} B)."
                    ),
                });
                out.skips.push(SkipEntry::new(
                    SkipCode::MaxTotalBytesCap,
                    Some(current_rel.to_string()),
                    format!(
                        "Expanded Claude @import size exceeds cap ({MAX_EXPANDED_BYTES} B) at line {}.",
                        inc.line
                    ),
                ));
            } else {
                out.expanded_raw_bytes = out.expanded_raw_bytes.saturating_add(raw_b);
                out.import_normalized_bytes = out.import_normalized_bytes.saturating_add(norm_b);
            }
            continue;
        }

        let rel_display = fs_safe::normalize_rel_path(&target_path, ctx.boundary_root);
        match fs_safe::safe_read_utf8(&target_path, &rel_display, budget) {
            Ok(read) => {
                if out.expanded_raw_bytes.saturating_add(read.raw_bytes_len) > MAX_EXPANDED_BYTES {
                    out.issues.push(IncludeIssue {
                        kind: IncludeIssueKind::CapReached,
                        source_file: current_rel.to_string(),
                        line: inc.line,
                        col: inc.col,
                        target: inc.target,
                        detail: format!(
                            "Expanded Claude @import size exceeds cap ({MAX_EXPANDED_BYTES} B)."
                        ),
                    });
                    out.skips.push(SkipEntry::new(
                        SkipCode::MaxTotalBytesCap,
                        Some(current_rel.to_string()),
                        format!(
                            "Expanded Claude @import size exceeds cap ({MAX_EXPANDED_BYTES} B) at line {}.",
                            inc.line
                        ),
                    ));
                    continue;
                }
                let before_raw = out.expanded_raw_bytes;
                let before_norm = out.import_normalized_bytes;
                let stripped = strip_claude_html_comments_and_fm(&read.content);
                let stripped_len = stripped.len() as u64;
                ctx.visited_sizes
                    .insert(canon.clone(), (read.raw_bytes_len, stripped_len));
                out.expanded_raw_bytes = out.expanded_raw_bytes.saturating_add(read.raw_bytes_len);
                out.import_normalized_bytes =
                    out.import_normalized_bytes.saturating_add(stripped_len);

                let target_content = read.content;
                out.loaded_files.push(LoadedFile {
                    abs_path: target_path.clone(),
                    rel_path: rel_display.clone(),
                    boundary_root: ctx.boundary_root.to_path_buf(),
                    layer: ctx.layer,
                    kind: ArtifactKind::OtherSecurity,
                    raw_bytes_len: read.raw_bytes_len,
                    content: target_content.clone(),
                    line_count: read.line_count,
                });
                out.loaded_depths.push(total_depth + 1);

                ctx.stack.push(canon.clone());
                expand_claude_recursive(
                    &target_path,
                    &rel_display,
                    &target_content,
                    total_depth + 1,
                    claude_hop + 1,
                    ctx,
                    budget,
                    out,
                );
                ctx.stack.pop();
                let subtree_raw = out.expanded_raw_bytes.saturating_sub(before_raw);
                let subtree_norm = out.import_normalized_bytes.saturating_sub(before_norm);
                ctx.visited_sizes.insert(canon, (subtree_raw, subtree_norm));
            }
            Err(skip) => out.skips.push(skip),
        }
    }
}

/// Strips YAML frontmatter and block HTML comments (`<!-- ... -->`) per Claude Code rendering (§3).
pub fn strip_claude_html_comments_and_fm(normalized_md: &str) -> String {
    let body = match parse_frontmatter(normalized_md) {
        crate::model::FrontmatterState::Parsed(fm) => &normalized_md[fm.body_byte_offset..],
        _ => normalized_md,
    };
    let md = scan_markdown(body, 0);
    if md.html_comments.is_empty() {
        return body.to_string();
    }
    let mut out = String::with_capacity(body.len());
    let mut cursor = 0usize;
    for sp in md.html_comments {
        if sp.start >= cursor && sp.end <= body.len() {
            out.push_str(&body[cursor..sp.start]);
            cursor = sp.end;
        }
    }
    if cursor <= body.len() {
        out.push_str(&body[cursor..]);
    }
    out
}
