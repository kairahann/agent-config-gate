use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use crate::model::{SkipCode, SkipEntry};
use crate::parse::glob::GlobPattern;

use super::path_guard::{
    is_meta_symlink_or_junction, is_symlink_or_junction, normalize_rel_path, normalize_slash_str,
};
use super::save::normalize_for_containment;
use super::{MAX_DEPTH, MAX_FILES};

/// Per-scan cache for canonical paths, dedupe containment keys, and completed directory walks.
/// Enforces a single global `MAX_FILES` discovery cap across all walks in a scan.
#[derive(Debug)]
pub struct WalkCache {
    canon_paths: HashMap<PathBuf, PathBuf>,
    dedupe_keys: HashMap<PathBuf, Vec<OsString>>,
    walked_subtrees: HashMap<PathBuf, (usize, Vec<(usize, PathBuf)>)>,
    pub reuse_subtrees: bool,
    discovered_files: usize,
    discovery_cap_emitted: bool,
}

impl Default for WalkCache {
    fn default() -> Self {
        Self::new()
    }
}

impl WalkCache {
    pub fn new() -> Self {
        Self {
            canon_paths: HashMap::new(),
            dedupe_keys: HashMap::new(),
            walked_subtrees: HashMap::new(),
            reuse_subtrees: true,
            discovered_files: 0,
            discovery_cap_emitted: false,
        }
    }

    /// Disables subtree reuse for the security-union pass so files created mid-scan are never missed.
    pub fn disable_subtree_reuse(&mut self) {
        self.reuse_subtrees = false;
    }

    pub fn canonicalize_cached(&mut self, path: &Path) -> PathBuf {
        if let Some(c) = self.canon_paths.get(path) {
            return c.clone();
        }
        let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        self.canon_paths.insert(path.to_path_buf(), canon.clone());
        canon
    }

    pub fn dedupe_key(&mut self, path: &Path) -> Vec<OsString> {
        if let Some(k) = self.dedupe_keys.get(path) {
            return k.clone();
        }
        let canon = self.canonicalize_cached(path);
        let key = normalize_for_containment(&canon);
        self.dedupe_keys.insert(path.to_path_buf(), key.clone());
        key
    }
}

struct WalkCtx<'a> {
    base_for_rel: &'a Path,
    max_depth: usize,
    pattern: Option<&'a GlobPattern>,
    cache: &'a mut WalkCache,
    out_files: &'a mut Vec<PathBuf>,
    skips: &'a mut Vec<SkipEntry>,
}

/// Deterministic sorted directory walk with scan-wide `MAX_FILES` cap and optional subtree caching.
pub fn walk_dir_sorted_cached(
    root: &Path,
    base_for_rel: &Path,
    max_depth: usize,
    cache: &mut WalkCache,
    out_files: &mut Vec<PathBuf>,
    skips: &mut Vec<SkipEntry>,
) {
    let mut ctx = WalkCtx {
        base_for_rel,
        max_depth: max_depth.min(MAX_DEPTH),
        pattern: None,
        cache,
        out_files,
        skips,
    };
    walk_recursive(&mut ctx, root, None, 0);
}

/// A filtered walk is not a complete subtree and must not populate or reuse
/// the unfiltered cache. All walks still share the scan-wide file budget.
pub(crate) fn instruction_files(
    base: &Path,
    pattern: &GlobPattern,
    cache: &mut WalkCache,
    skips: &mut Vec<SkipEntry>,
) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut ctx = WalkCtx {
        base_for_rel: base,
        max_depth: 8,
        pattern: Some(pattern),
        cache,
        out_files: &mut files,
        skips,
    };
    walk_recursive(&mut ctx, base, None, 0);
    files
}

fn walk_recursive(ctx: &mut WalkCtx<'_>, dir: &Path, parent_canon: Option<&Path>, depth: usize) {
    if ctx.cache.discovery_cap_emitted {
        return;
    }
    if depth > ctx.max_depth {
        ctx.skips.push(SkipEntry::new(
            SkipCode::MaxDepthCap,
            Some(normalize_rel_path(dir, ctx.base_for_rel)),
            format!("Exceeded max_depth cap ({}).", ctx.max_depth),
        ));
        return;
    }

    // Always re-stat directory before reading entries to close synthetic-path symlink races.
    match is_symlink_or_junction(dir) {
        Ok(true) => {
            ctx.skips.push(SkipEntry::new(
                SkipCode::SymlinkSkipped,
                Some(normalize_rel_path(dir, ctx.base_for_rel)),
                "Skipped symlink/junction directory.",
            ));
            return;
        }
        Err(code) => {
            ctx.skips.push(SkipEntry::new(
                code,
                Some(normalize_rel_path(dir, ctx.base_for_rel)),
                "Unable to inspect directory metadata.",
            ));
            return;
        }
        Ok(false) => {}
    }

    let canon_dir = match (parent_canon, dir.file_name()) {
        (Some(pc), Some(name)) => pc.join(name),
        _ => ctx.cache.canonicalize_cached(dir),
    };

    let remaining_depth = ctx.max_depth - depth;
    if try_reuse_cached_subtree(ctx, &canon_dir, remaining_depth) {
        return;
    }

    let start_out_len = ctx.out_files.len();
    let Some(entries) = read_sorted_entries(ctx, dir) else {
        return;
    };

    for (_, path, cached_ft) in entries {
        if check_discovery_cap(ctx, &path) {
            break;
        }
        let Some(is_dir) = resolve_entry_is_dir(ctx, &path, cached_ft) else {
            continue;
        };
        if is_dir {
            walk_recursive(ctx, &path, Some(&canon_dir), depth + 1);
        } else {
            record_discovered_file(ctx, &canon_dir, path);
        }
    }

    store_cached_subtree(ctx, dir, canon_dir, remaining_depth, start_out_len);
}

fn try_reuse_cached_subtree(
    ctx: &mut WalkCtx<'_>,
    canon_dir: &Path,
    remaining_depth: usize,
) -> bool {
    if ctx.pattern.is_some() || !ctx.cache.reuse_subtrees {
        return false;
    }
    let Some((cached_depth, cached_files)) = ctx.cache.walked_subtrees.get(canon_dir) else {
        return false;
    };
    if *cached_depth < remaining_depth {
        return false;
    }
    let matching: Vec<PathBuf> = cached_files
        .iter()
        .filter(|(rel_d, _)| *rel_d <= remaining_depth)
        .map(|(_, p)| p.clone())
        .collect();
    if ctx.cache.discovered_files.saturating_add(matching.len()) >= MAX_FILES {
        return false;
    }
    ctx.cache.discovered_files = ctx.cache.discovered_files.saturating_add(matching.len());
    ctx.out_files.extend(matching);
    true
}

fn read_sorted_entries(
    ctx: &mut WalkCtx<'_>,
    dir: &Path,
) -> Option<Vec<(String, PathBuf, Option<fs::FileType>)>> {
    let read_dir = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => {
            ctx.skips.push(SkipEntry::new(
                SkipCode::UnreadableFile,
                Some(normalize_rel_path(dir, ctx.base_for_rel)),
                "Unable to read directory entries.",
            ));
            return None;
        }
    };

    let mut entries: Vec<(String, PathBuf, Option<fs::FileType>)> = Vec::new();
    for item in read_dir {
        let Ok(ent) = item else {
            ctx.skips.push(SkipEntry::new(
                SkipCode::UnreadableFile,
                Some(normalize_rel_path(dir, ctx.base_for_rel)),
                "Failed to enumerate a directory entry.",
            ));
            continue;
        };
        let p = ent.path();
        let ft = ent.file_type().ok();
        if let Some(glob) = ctx.pattern {
            if !entry_matches_glob(glob, &p, ft, ctx.base_for_rel) {
                continue;
            }
        }
        if ctx.cache.discovered_files + entries.len() >= MAX_FILES {
            if !ctx.cache.discovery_cap_emitted {
                ctx.cache.discovery_cap_emitted = true;
                ctx.skips.push(SkipEntry::new(
                    SkipCode::MaxFilesCap,
                    Some(normalize_rel_path(dir, ctx.base_for_rel)),
                    format!("Exceeded scan-wide max_files discovery cap ({MAX_FILES})."),
                ));
            }
            break;
        }
        entries.push((normalize_slash_str(&p), p, ft));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Some(entries)
}

fn entry_matches_glob(
    glob: &GlobPattern,
    path: &Path,
    ft: Option<fs::FileType>,
    base_for_rel: &Path,
) -> bool {
    // read_dir returns children of this exact base. GlobPattern already
    // normalizes separators, so avoid rebuilding two component vectors.
    let rel = match path.strip_prefix(base_for_rel) {
        Ok(suffix) => suffix.to_string_lossy(),
        Err(_) => normalize_rel_path(path, base_for_rel).into(),
    };
    match ft {
        Some(t) if t.is_dir() => glob.matches_descendants(&rel),
        Some(t) if t.is_file() => glob.is_match(&rel),
        _ => glob.is_match(&rel) || glob.matches_descendants(&rel),
    }
}

fn check_discovery_cap(ctx: &mut WalkCtx<'_>, path: &Path) -> bool {
    if ctx.cache.discovery_cap_emitted {
        return true;
    }
    if ctx.cache.discovered_files < MAX_FILES {
        return false;
    }
    ctx.cache.discovery_cap_emitted = true;
    ctx.skips.push(SkipEntry::new(
        SkipCode::MaxFilesCap,
        Some(normalize_rel_path(path, ctx.base_for_rel)),
        format!("Exceeded scan-wide max_files discovery cap ({MAX_FILES})."),
    ));
    true
}

fn resolve_entry_is_dir(
    ctx: &mut WalkCtx<'_>,
    path: &Path,
    cached_ft: Option<fs::FileType>,
) -> Option<bool> {
    match cached_ft {
        Some(ft) if ft.is_symlink() => {
            ctx.skips.push(SkipEntry::new(
                SkipCode::SymlinkSkipped,
                Some(normalize_rel_path(path, ctx.base_for_rel)),
                "Skipped symlink or junction.",
            ));
            None
        }
        // Child directories are immediately re-stated via `is_symlink_or_junction(dir)`
        // upon entering `walk_recursive`, avoiding redundant double `symlink_metadata` syscalls.
        Some(ft) if ft.is_dir() => Some(true),
        Some(ft) if ft.is_file() => Some(false),
        _ => resolve_entry_via_metadata(ctx, path),
    }
}

fn resolve_entry_via_metadata(ctx: &mut WalkCtx<'_>, path: &Path) -> Option<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(_) => {
            ctx.skips.push(SkipEntry::new(
                SkipCode::UnreadableFile,
                Some(normalize_rel_path(path, ctx.base_for_rel)),
                "Failed to read entry metadata.",
            ));
            return None;
        }
    };
    if is_meta_symlink_or_junction(path, &meta) {
        ctx.skips.push(SkipEntry::new(
            SkipCode::SymlinkSkipped,
            Some(normalize_rel_path(path, ctx.base_for_rel)),
            "Skipped symlink or junction.",
        ));
        return None;
    }
    if !meta.is_dir()
        && ctx
            .pattern
            .is_some_and(|g| !g.is_match(&normalize_rel_path(path, ctx.base_for_rel)))
    {
        return None;
    }
    Some(meta.is_dir())
}

fn record_discovered_file(ctx: &mut WalkCtx<'_>, canon_dir: &Path, path: PathBuf) {
    ctx.cache.discovered_files += 1;
    if let Some(name) = path.file_name() {
        let canon_file = canon_dir.join(name);
        let dedupe = normalize_for_containment(&canon_file);
        ctx.cache.canon_paths.insert(path.clone(), canon_file);
        ctx.cache.dedupe_keys.insert(path.clone(), dedupe);
    }
    ctx.out_files.push(path);
}

fn store_cached_subtree(
    ctx: &mut WalkCtx<'_>,
    dir: &Path,
    canon_dir: PathBuf,
    remaining_depth: usize,
    start_out_len: usize,
) {
    if ctx.pattern.is_some() || ctx.cache.discovery_cap_emitted || !ctx.cache.reuse_subtrees {
        return;
    }
    let base_comps = dir.components().count();
    let collected: Vec<(usize, PathBuf)> = ctx.out_files[start_out_len..]
        .iter()
        .map(|p| {
            let rel_d = p
                .parent()
                .map(|par| par.components().count().saturating_sub(base_comps))
                .unwrap_or(0);
            (rel_d, p.clone())
        })
        .collect();
    let entry = ctx
        .cache
        .walked_subtrees
        .entry(canon_dir)
        .or_insert_with(|| (remaining_depth, Vec::new()));
    if remaining_depth >= entry.0 {
        *entry = (remaining_depth, collected);
    }
}
