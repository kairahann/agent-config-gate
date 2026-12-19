mod nested;
mod save;

pub use nested::{discover_nested_agent_configs, NestedConfigDiscovery};
pub use save::{
    atomic_write_utf8, atomic_write_utf8_protected, is_path_within, lexical_normalize,
    normalize_for_containment, normalize_project_root, normalize_user_root,
    resolve_canonical_target, resolve_opencode_local_path, resolve_relative_checked,
    validate_save_target,
};

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use crate::model::{AppError, SkipCode, SkipEntry};
use crate::parse::glob::GlobPattern;

pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_FILES: usize = 5_000;
pub const MAX_DEPTH: usize = 16;
pub const MAX_TOTAL_BYTES: u64 = 50 * 1024 * 1024;

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
#[cfg(windows)]
const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
#[cfg(windows)]
const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

#[derive(Debug, Clone)]
pub struct ReadResult {
    pub raw_bytes_len: u64,
    pub content: String,
    pub line_count: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ReadBudget {
    pub files_read: usize,
    pub total_bytes_read: u64,
}

impl ReadBudget {
    pub fn new() -> Self {
        Self::default()
    }
}

pub(super) fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(s) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{s}"))
    } else if let Some(s) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(s)
    } else {
        path.to_path_buf()
    }
}

fn display_components(path: &Path) -> Vec<String> {
    strip_verbatim_prefix(path)
        .components()
        .filter_map(|c| match c {
            Component::Prefix(p) => Some(p.as_os_str().to_string_lossy().into_owned()),
            Component::RootDir => Some("/".to_string()),
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            Component::ParentDir => Some("..".to_string()),
            Component::CurDir => None,
        })
        .collect()
}

pub fn normalize_rel_path(path: &Path, base: &Path) -> String {
    let p_comps = display_components(path);
    let b_comps = display_components(base);

    let matches_base = !b_comps.is_empty()
        && p_comps.len() >= b_comps.len()
        && p_comps[..b_comps.len()]
            .iter()
            .zip(b_comps.iter())
            .all(|(a, b)| {
                #[cfg(windows)]
                {
                    a.eq_ignore_ascii_case(b)
                }
                #[cfg(not(windows))]
                {
                    a == b
                }
            });

    let rel_slice: &[String] = if matches_base {
        &p_comps[b_comps.len()..]
    } else {
        let skip = p_comps
            .iter()
            .take_while(|c| c.as_str() == "/" || c.ends_with(':'))
            .count();
        &p_comps[skip..]
    };

    if rel_slice.is_empty() {
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| ".".to_string())
    } else {
        rel_slice.join("/")
    }
}

pub fn normalize_slash_str(path: &Path) -> String {
    let raw = path.to_string_lossy();
    raw.replace('\\', "/")
}

pub fn is_meta_symlink_or_junction(path: &Path, meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
            return false;
        }
    }
    fs::read_link(path).is_ok()
}

pub fn is_symlink_or_junction(path: &Path) -> Result<bool, SkipCode> {
    let meta = fs::symlink_metadata(path).map_err(|_| SkipCode::UnreadableFile)?;
    Ok(is_meta_symlink_or_junction(path, &meta))
}

fn component_eq(a: &Component<'_>, b: &Component<'_>) -> bool {
    #[cfg(windows)]
    {
        match (a, b) {
            (Component::Prefix(pa), Component::Prefix(pb)) => pa
                .as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&pb.as_os_str().to_string_lossy()),
            (Component::Normal(na), Component::Normal(nb)) => na
                .to_string_lossy()
                .eq_ignore_ascii_case(&nb.to_string_lossy()),
            (Component::RootDir, Component::RootDir)
            | (Component::CurDir, Component::CurDir)
            | (Component::ParentDir, Component::ParentDir) => true,
            _ => false,
        }
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

fn components_below_root(target: &Path, root: &Path) -> Option<(PathBuf, Vec<OsString>)> {
    let t_norm = lexical_normalize(&strip_verbatim_prefix(target));
    let b_norm = lexical_normalize(&strip_verbatim_prefix(root));
    let t_comps: Vec<Component<'_>> = t_norm.components().collect();
    let b_comps: Vec<Component<'_>> = b_norm.components().collect();
    if b_comps.is_empty() || t_comps.len() < b_comps.len() {
        return None;
    }
    if !t_comps[..b_comps.len()]
        .iter()
        .zip(b_comps.iter())
        .all(|(a, b)| component_eq(a, b))
    {
        return None;
    }
    let tail = t_comps[b_comps.len()..]
        .iter()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_os_string()),
            _ => None,
        })
        .collect();
    Some((b_norm, tail))
}

/// Inspects `target` and every intermediate path component strictly below `boundary_root`
/// (lexically, before canonicalization) and returns `true` if any is a symlink or NTFS junction.
/// Returns `false` when `target` is lexically outside `boundary_root` so plain `../` escapes
/// continue to emit `SkipCode::ExternalImportDisallowed`.
pub fn has_symlink_or_junction_component_within(target: &Path, boundary_root: &Path) -> bool {
    let found = components_below_root(target, boundary_root).or_else(|| {
        let canon_root = fs::canonicalize(boundary_root).ok()?;
        let canon_clean = strip_verbatim_prefix(&canon_root);
        components_below_root(target, &canon_clean)
    });
    let Some((mut cur, tail)) = found else {
        return false;
    };
    for part in tail {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_meta_symlink_or_junction(&cur, &meta) {
                    return true;
                }
            }
            Err(_) => return false,
        }
    }
    false
}

#[cfg(windows)]
pub fn is_cloud_placeholder(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    let attrs = meta.file_attributes();
    (attrs
        & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_OFFLINE))
        != 0
}

#[cfg(not(windows))]
pub fn is_cloud_placeholder(_meta: &fs::Metadata) -> bool {
    false
}

pub fn normalize_text(raw: &str) -> (String, usize) {
    let without_bom = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    if !without_bom.contains('\r') {
        let line_count = count_lines_normalized(without_bom);
        return (without_bom.to_string(), line_count);
    }
    let mut out = String::with_capacity(without_bom.len());
    let bytes = without_bom.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            out.push('\n');
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
        } else {
            let rest = &without_bom[i..];
            if let Some(ch) = rest.chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
    }
    let line_count = count_lines_normalized(&out);
    (out, line_count)
}

pub fn count_lines_normalized(normalized: &str) -> usize {
    if normalized.is_empty() {
        return 0;
    }
    let trimmed_one = normalized.strip_suffix('\n').unwrap_or(normalized);
    if trimmed_one.is_empty() {
        return 1;
    }
    trimmed_one.bytes().filter(|&b| b == b'\n').count() + 1
}

pub fn safe_read_utf8(
    path: &Path,
    rel_display: &str,
    budget: &mut ReadBudget,
) -> Result<ReadResult, SkipEntry> {
    safe_read_utf8_inner(path, rel_display, budget, false).map(|(r, _)| r)
}

pub fn safe_read_utf8_with_raw(
    path: &Path,
    rel_display: &str,
    budget: &mut ReadBudget,
) -> Result<(ReadResult, Vec<u8>), SkipEntry> {
    safe_read_utf8_inner(path, rel_display, budget, true)
}

fn safe_read_utf8_inner(
    path: &Path,
    rel_display: &str,
    budget: &mut ReadBudget,
    keep_raw: bool,
) -> Result<(ReadResult, Vec<u8>), SkipEntry> {
    if budget.files_read >= MAX_FILES {
        return Err(SkipEntry::new(
            SkipCode::MaxFilesCap,
            Some(rel_display.to_string()),
            format!("Exceeded max_files cap ({MAX_FILES})."),
        ));
    }
    let meta_before = fs::symlink_metadata(path).map_err(|_| {
        SkipEntry::new(
            SkipCode::UnreadableFile,
            Some(rel_display.to_string()),
            "Unable to inspect file metadata.",
        )
    })?;

    if is_meta_symlink_or_junction(path, &meta_before) {
        return Err(SkipEntry::new(
            SkipCode::SymlinkSkipped,
            Some(rel_display.to_string()),
            "Skipped symlink or directory junction by default.",
        ));
    }

    if is_cloud_placeholder(&meta_before) {
        return Err(SkipEntry::new(
            SkipCode::CloudPlaceholderSkipped,
            Some(rel_display.to_string()),
            "Skipped dehydrated cloud placeholder file to preserve offline execution.",
        ));
    }

    if !meta_before.file_type().is_file() {
        return Err(SkipEntry::new(
            SkipCode::NonRegularFile,
            Some(rel_display.to_string()),
            "Skipped non-regular file (FIFO, socket, device, or directory).",
        ));
    }

    let len_before = meta_before.len();
    if len_before > MAX_FILE_BYTES {
        return Err(SkipEntry::new(
            SkipCode::FileTooLarge,
            Some(rel_display.to_string()),
            format!("File exceeds max_file_bytes cap ({MAX_FILE_BYTES} bytes)."),
        ));
    }

    if budget.total_bytes_read.saturating_add(len_before) > MAX_TOTAL_BYTES {
        return Err(SkipEntry::new(
            SkipCode::MaxTotalBytesCap,
            Some(rel_display.to_string()),
            format!("Exceeded max_total_bytes cap ({MAX_TOTAL_BYTES} bytes)."),
        ));
    }

    let mtime_before = meta_before.modified().ok();
    let file = fs::File::open(path).map_err(|_| {
        SkipEntry::new(
            SkipCode::UnreadableFile,
            Some(rel_display.to_string()),
            "Failed to open file for reading.",
        )
    })?;
    let handle_meta = file.metadata().map_err(|_| {
        SkipEntry::new(
            SkipCode::InconsistentSnapshot,
            Some(rel_display.to_string()),
            "Unable to inspect opened file handle metadata.",
        )
    })?;
    if !handle_meta.file_type().is_file() || is_cloud_placeholder(&handle_meta) {
        return Err(SkipEntry::new(
            SkipCode::InconsistentSnapshot,
            Some(rel_display.to_string()),
            "File type or cloud state changed before open (TOCTOU mismatch).",
        ));
    }
    if handle_meta.len() > MAX_FILE_BYTES {
        return Err(SkipEntry::new(
            SkipCode::FileTooLarge,
            Some(rel_display.to_string()),
            format!("File exceeds max_file_bytes cap ({MAX_FILE_BYTES} bytes)."),
        ));
    }

    let mut bytes = Vec::with_capacity((len_before as usize).min(MAX_FILE_BYTES as usize));
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| {
            SkipEntry::new(
                SkipCode::UnreadableFile,
                Some(rel_display.to_string()),
                "Failed to read file contents.",
            )
        })?;

    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(SkipEntry::new(
            SkipCode::FileTooLarge,
            Some(rel_display.to_string()),
            format!("File grew past max_file_bytes cap ({MAX_FILE_BYTES} bytes)."),
        ));
    }

    let meta_after = fs::symlink_metadata(path).map_err(|_| {
        SkipEntry::new(
            SkipCode::InconsistentSnapshot,
            Some(rel_display.to_string()),
            "File metadata unavailable after read.",
        )
    })?;
    if is_meta_symlink_or_junction(path, &meta_after)
        || is_cloud_placeholder(&meta_after)
        || !meta_after.file_type().is_file()
    {
        return Err(SkipEntry::new(
            SkipCode::InconsistentSnapshot,
            Some(rel_display.to_string()),
            "File changed to symlink, placeholder, or non-regular entry during read.",
        ));
    }
    let mtime_after = meta_after.modified().ok();
    let handle_mtime = handle_meta.modified().ok();
    if bytes.len() as u64 != len_before
        || meta_after.len() != len_before
        || handle_meta.len() != len_before
        || mtime_after != mtime_before
        || handle_mtime != mtime_before
    {
        return Err(SkipEntry::new(
            SkipCode::InconsistentSnapshot,
            Some(rel_display.to_string()),
            "File changed concurrently during read (TOCTOU snapshot mismatch).",
        ));
    }

    let raw_bytes_len = bytes.len() as u64;
    budget.files_read += 1;
    budget.total_bytes_read = budget.total_bytes_read.saturating_add(raw_bytes_len);

    let raw_copy = if keep_raw { bytes.clone() } else { Vec::new() };
    let raw_str = String::from_utf8(bytes).map_err(|_| {
        SkipEntry::new(
            SkipCode::InvalidUtf8,
            Some(rel_display.to_string()),
            "File contains invalid UTF-8 byte sequences.",
        )
    })?;

    let (content, line_count) = if raw_str.starts_with('\u{FEFF}') || raw_str.contains('\r') {
        normalize_text(&raw_str)
    } else {
        let lines = count_lines_normalized(&raw_str);
        (raw_str, lines)
    };
    Ok((
        ReadResult {
            raw_bytes_len,
            content,
            line_count,
        },
        raw_copy,
    ))
}

/// Bounded, no-symlink UTF-8 reader for auxiliary JSON inputs (`acg.config.json`, `--compare`).
pub fn read_bounded_utf8_no_symlink(
    path: &Path,
    err_code: &'static str,
    label: &str,
) -> Result<String, AppError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|_| AppError::new(err_code, format!("Failed to read {label}.")))?;
    if is_meta_symlink_or_junction(path, &meta) {
        return Err(AppError::new(
            err_code,
            format!("Refusing to read {label} through a symlink or junction."),
        ));
    }
    if is_cloud_placeholder(&meta) || !meta.file_type().is_file() {
        return Err(AppError::new(
            err_code,
            format!("{label} must be a regular local file."),
        ));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(AppError::new(
            err_code,
            format!("{label} exceeds maximum allowed size ({MAX_FILE_BYTES} bytes)."),
        ));
    }
    let file = fs::File::open(path)
        .map_err(|_| AppError::new(err_code, format!("Failed to read {label}.")))?;
    let handle_meta = file
        .metadata()
        .map_err(|_| AppError::new(err_code, format!("Failed to inspect {label} handle.")))?;
    if is_cloud_placeholder(&handle_meta) || !handle_meta.file_type().is_file() {
        return Err(AppError::new(
            err_code,
            format!("{label} must be a regular local file."),
        ));
    }
    if handle_meta.len() > MAX_FILE_BYTES {
        return Err(AppError::new(
            err_code,
            format!("{label} exceeds maximum allowed size ({MAX_FILE_BYTES} bytes)."),
        ));
    }
    let mtime_before = handle_meta.modified().ok();
    let len_before = handle_meta.len();

    let mut bytes = Vec::with_capacity((len_before as usize).min(MAX_FILE_BYTES as usize));
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| AppError::new(err_code, format!("Failed to read {label}.")))?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(AppError::new(
            err_code,
            format!("{label} exceeds maximum allowed size ({MAX_FILE_BYTES} bytes)."),
        ));
    }
    let meta_after = fs::symlink_metadata(path)
        .map_err(|_| AppError::new(err_code, format!("Failed to verify {label} after read.")))?;
    if is_meta_symlink_or_junction(path, &meta_after)
        || is_cloud_placeholder(&meta_after)
        || !meta_after.file_type().is_file()
        || meta_after.len() != len_before
        || meta_after.len() != bytes.len() as u64
        || mtime_before != meta_after.modified().ok()
    {
        return Err(AppError::new(
            err_code,
            format!("{label} changed concurrently during read."),
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| AppError::new(err_code, format!("{label} contains invalid UTF-8.")))
}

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

/// Deterministic sorted directory walk with scan-wide `MAX_FILES` cap and optional subtree caching.
pub fn walk_dir_sorted_cached(
    root: &Path,
    base_for_rel: &Path,
    max_depth: usize,
    cache: &mut WalkCache,
    out_files: &mut Vec<PathBuf>,
    skips: &mut Vec<SkipEntry>,
) {
    let eff_max = max_depth.min(MAX_DEPTH);
    walk_recursive(
        root,
        None,
        base_for_rel,
        0,
        eff_max,
        None,
        cache,
        out_files,
        skips,
    );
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
    walk_recursive(
        base,
        None,
        base,
        0,
        8,
        Some(pattern),
        cache,
        &mut files,
        skips,
    );
    files
}

#[allow(clippy::too_many_arguments)]
fn walk_recursive(
    dir: &Path,
    parent_canon: Option<&Path>,
    base_for_rel: &Path,
    depth: usize,
    max_depth: usize,
    pattern: Option<&GlobPattern>,
    cache: &mut WalkCache,
    out_files: &mut Vec<PathBuf>,
    skips: &mut Vec<SkipEntry>,
) {
    if cache.discovery_cap_emitted {
        return;
    }
    if depth > max_depth {
        skips.push(SkipEntry::new(
            SkipCode::MaxDepthCap,
            Some(normalize_rel_path(dir, base_for_rel)),
            format!("Exceeded max_depth cap ({max_depth})."),
        ));
        return;
    }

    // Always re-stat directory before reading entries to close synthetic-path symlink races.
    match is_symlink_or_junction(dir) {
        Ok(true) => {
            skips.push(SkipEntry::new(
                SkipCode::SymlinkSkipped,
                Some(normalize_rel_path(dir, base_for_rel)),
                "Skipped symlink/junction directory.",
            ));
            return;
        }
        Err(code) => {
            skips.push(SkipEntry::new(
                code,
                Some(normalize_rel_path(dir, base_for_rel)),
                "Unable to inspect directory metadata.",
            ));
            return;
        }
        Ok(false) => {}
    }
    let canon_dir = match (parent_canon, dir.file_name()) {
        (Some(pc), Some(name)) => pc.join(name),
        _ => cache.canonicalize_cached(dir),
    };

    let remaining_depth = max_depth - depth;
    if pattern.is_none() && cache.reuse_subtrees {
        if let Some((cached_depth, cached_files)) = cache.walked_subtrees.get(&canon_dir) {
            if *cached_depth >= remaining_depth {
                let matching: Vec<PathBuf> = cached_files
                    .iter()
                    .filter(|(rel_d, _)| *rel_d <= remaining_depth)
                    .map(|(_, p)| p.clone())
                    .collect();
                if cache.discovered_files.saturating_add(matching.len()) < MAX_FILES {
                    cache.discovered_files = cache.discovered_files.saturating_add(matching.len());
                    out_files.extend(matching);
                    return;
                }
            }
        }
    }

    let start_out_len = out_files.len();

    let read_dir = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => {
            skips.push(SkipEntry::new(
                SkipCode::UnreadableFile,
                Some(normalize_rel_path(dir, base_for_rel)),
                "Unable to read directory entries.",
            ));
            return;
        }
    };

    let mut entries: Vec<(String, PathBuf, Option<fs::FileType>)> = Vec::new();
    for item in read_dir {
        let Ok(ent) = item else {
            skips.push(SkipEntry::new(
                SkipCode::UnreadableFile,
                Some(normalize_rel_path(dir, base_for_rel)),
                "Failed to enumerate a directory entry.",
            ));
            continue;
        };
        let p = ent.path();
        let ft = ent.file_type().ok();
        if let Some(glob) = pattern {
            // read_dir returns children of this exact base. GlobPattern already
            // normalizes separators, so avoid rebuilding two component vectors.
            let rel = match p.strip_prefix(base_for_rel) {
                Ok(suffix) => suffix.to_string_lossy(),
                Err(_) => normalize_rel_path(&p, base_for_rel).into(),
            };
            let matches = match ft {
                Some(t) if t.is_dir() => glob.matches_descendants(&rel),
                Some(t) if t.is_file() => glob.is_match(&rel),
                _ => glob.is_match(&rel) || glob.matches_descendants(&rel),
            };
            if !matches {
                continue;
            }
        }
        if cache.discovered_files + entries.len() >= MAX_FILES {
            if !cache.discovery_cap_emitted {
                cache.discovery_cap_emitted = true;
                skips.push(SkipEntry::new(
                    SkipCode::MaxFilesCap,
                    Some(normalize_rel_path(dir, base_for_rel)),
                    format!("Exceeded scan-wide max_files discovery cap ({MAX_FILES})."),
                ));
            }
            break;
        }
        entries.push((normalize_slash_str(&p), p, ft));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (_, path, cached_ft) in entries {
        if cache.discovery_cap_emitted || cache.discovered_files >= MAX_FILES {
            if !cache.discovery_cap_emitted {
                cache.discovery_cap_emitted = true;
                skips.push(SkipEntry::new(
                    SkipCode::MaxFilesCap,
                    Some(normalize_rel_path(&path, base_for_rel)),
                    format!("Exceeded scan-wide max_files discovery cap ({MAX_FILES})."),
                ));
            }
            break;
        }
        let is_dir = match cached_ft {
            Some(ft) if ft.is_symlink() => {
                skips.push(SkipEntry::new(
                    SkipCode::SymlinkSkipped,
                    Some(normalize_rel_path(&path, base_for_rel)),
                    "Skipped symlink or junction.",
                ));
                continue;
            }
            // Child directories are immediately re-stated via `is_symlink_or_junction(dir)`
            // upon entering `walk_recursive`, avoiding redundant double `symlink_metadata` syscalls.
            Some(ft) if ft.is_dir() => true,
            Some(ft) if ft.is_file() => false,
            _ => match fs::symlink_metadata(&path) {
                Ok(meta) => {
                    if is_meta_symlink_or_junction(&path, &meta) {
                        skips.push(SkipEntry::new(
                            SkipCode::SymlinkSkipped,
                            Some(normalize_rel_path(&path, base_for_rel)),
                            "Skipped symlink or junction.",
                        ));
                        continue;
                    }
                    if !meta.is_dir()
                        && pattern
                            .is_some_and(|g| !g.is_match(&normalize_rel_path(&path, base_for_rel)))
                    {
                        continue;
                    }
                    meta.is_dir()
                }
                Err(_) => {
                    skips.push(SkipEntry::new(
                        SkipCode::UnreadableFile,
                        Some(normalize_rel_path(&path, base_for_rel)),
                        "Failed to read entry metadata.",
                    ));
                    continue;
                }
            },
        };
        if is_dir {
            walk_recursive(
                &path,
                Some(&canon_dir),
                base_for_rel,
                depth + 1,
                max_depth,
                pattern,
                cache,
                out_files,
                skips,
            );
        } else {
            cache.discovered_files += 1;
            if let Some(name) = path.file_name() {
                let canon_file = canon_dir.join(name);
                let dedupe = normalize_for_containment(&canon_file);
                cache.canon_paths.insert(path.clone(), canon_file);
                cache.dedupe_keys.insert(path.clone(), dedupe);
            }
            out_files.push(path);
        }
    }

    if pattern.is_none() && !cache.discovery_cap_emitted && cache.reuse_subtrees {
        let base_comps = dir.components().count();
        let collected: Vec<(usize, PathBuf)> = out_files[start_out_len..]
            .iter()
            .map(|p| {
                let rel_d = p
                    .parent()
                    .map(|par| par.components().count().saturating_sub(base_comps))
                    .unwrap_or(0);
                (rel_d, p.clone())
            })
            .collect();
        let entry = cache
            .walked_subtrees
            .entry(canon_dir)
            .or_insert_with(|| (remaining_depth, Vec::new()));
        if remaining_depth >= entry.0 {
            *entry = (remaining_depth, collected);
        }
    }
}

pub fn find_git_root(start: &Path) -> Option<PathBuf> {
    let mut cur = start;
    for _ in 0..=MAX_DEPTH {
        if cur.join(".git").exists() {
            return Some(cur.to_path_buf());
        }
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => break,
        }
    }
    None
}
