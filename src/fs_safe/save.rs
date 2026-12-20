use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::model::AppError;

use super::{is_symlink_or_junction, strip_verbatim_prefix};

/// Normalize path components for safe containment comparison and deduplication.
/// On Unix, preserves raw native `OsString` bytes losslessly so distinct non-UTF-8 paths never
/// collide on `U+FFFD`. On Windows, strips `\\?\` / `\\?\UNC\` and ASCII-lowercases components.
/// Never pops `Prefix` or `RootDir` components; preserves leading `..` on relative paths.
pub fn normalize_for_containment(path: &Path) -> Vec<OsString> {
    #[cfg(windows)]
    let clean = strip_verbatim_prefix(path);
    #[cfg(not(windows))]
    let clean = path;

    let mut comps: Vec<OsString> = Vec::new();
    let mut root_len = 0usize;
    let parent_tok = OsString::from("..");
    for c in clean.components() {
        match c {
            Component::Prefix(p) => {
                #[cfg(windows)]
                {
                    let s = p.as_os_str().to_string_lossy().to_ascii_lowercase();
                    comps.push(OsString::from(s));
                }
                #[cfg(not(windows))]
                {
                    comps.push(p.as_os_str().to_os_string());
                }
                root_len = comps.len();
            }
            Component::RootDir => {
                comps.push(OsString::from("/"));
                root_len = comps.len();
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if comps.len() > root_len && comps.last() != Some(&parent_tok) {
                    comps.pop();
                } else if root_len == 0 {
                    comps.push(parent_tok.clone());
                }
            }
            Component::Normal(n) => {
                #[cfg(windows)]
                {
                    let s = n.to_string_lossy().to_ascii_lowercase();
                    comps.push(OsString::from(s));
                }
                #[cfg(not(windows))]
                {
                    comps.push(n.to_os_string());
                }
            }
        }
    }
    comps
}

pub fn is_path_within(candidate: &Path, protected_root: &Path) -> bool {
    let cand_comps = normalize_for_containment(candidate);
    let root_comps = normalize_for_containment(protected_root);
    if root_comps.is_empty() || cand_comps.len() < root_comps.len() {
        return false;
    }
    cand_comps[..root_comps.len()] == root_comps[..]
}

pub fn resolve_canonical_target(target: &Path) -> Result<PathBuf, AppError> {
    if target.as_os_str().is_empty() {
        return Err(AppError::new(
            "save_guard_invalid_path",
            "Refusing to write output file to an empty path.",
        ));
    }
    let mut abs = if target.is_absolute() {
        target.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| {
                AppError::new(
                    "cwd_unavailable",
                    "Unable to resolve current working directory.",
                )
            })?
            .join(target)
    };

    // If pass 1 collapses any `..` segments in a missing tail, run pass 2 on the normalized
    // path so newly reached leaf symlinks, ancestor junctions, and existing parents are verified.
    for _ in 0..2 {
        let (resolved, had_parent_dir) = resolve_canonical_target_once(&abs)?;
        if !had_parent_dir {
            return Ok(resolved);
        }
        abs = resolved;
    }
    Ok(abs)
}

fn resolve_canonical_target_once(abs: &Path) -> Result<(PathBuf, bool), AppError> {
    if let Ok(meta) = fs::symlink_metadata(abs) {
        if matches!(is_symlink_or_junction(abs), Ok(true)) {
            return Err(AppError::new(
                "save_guard_symlink",
                "Refusing to write output file through a symlink or junction.",
            ));
        }
        if !meta.file_type().is_file() {
            return Err(AppError::new(
                "save_guard_non_regular",
                "Refusing to write output file to an existing directory or non-regular path.",
            ));
        }
    }

    let mut tail: Vec<OsString> = Vec::new();
    let mut had_parent_dir = false;
    let mut cur = abs;
    while fs::symlink_metadata(cur).is_err() {
        match cur.components().next_back() {
            Some(Component::Normal(name)) => tail.push(name.to_os_string()),
            Some(Component::ParentDir) => {
                had_parent_dir = true;
                tail.push(OsString::from(".."));
            }
            Some(Component::CurDir) => {}
            _ => {
                return Err(AppError::new(
                    "save_guard_invalid_parent",
                    "Unable to find existing parent directory for output file path.",
                ));
            }
        }
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => {
                return Err(AppError::new(
                    "save_guard_invalid_parent",
                    "Unable to find existing parent directory for output file path.",
                ));
            }
        }
    }

    // Walk every existing ancestor of the pre-canonical path and refuse symlinks/junctions
    // (exempting top-level single-component OS aliases such as macOS `/var` -> `/private/var`).
    let mut check_anc = cur;
    loop {
        let normal_count = check_anc
            .components()
            .filter(|c| matches!(c, std::path::Component::Normal(_)))
            .count();
        if normal_count >= 2 && matches!(is_symlink_or_junction(check_anc), Ok(true)) {
            return Err(AppError::new(
                "save_guard_symlink",
                "Refusing to write output file through a symlinked or junction ancestor directory.",
            ));
        }
        match check_anc.parent() {
            Some(p) if p != check_anc => check_anc = p,
            _ => break,
        }
    }
    let mut canonical = fs::canonicalize(cur).map_err(|_| {
        AppError::new(
            "save_guard_canonicalize_failed",
            "Failed to canonicalize parent directory for output file path.",
        )
    })?;
    for part in tail.into_iter().rev() {
        canonical.push(part);
    }
    Ok((lexical_normalize(&canonical), had_parent_dir))
}

pub fn validate_save_target(
    target: &Path,
    protected_roots: &[PathBuf],
) -> Result<PathBuf, AppError> {
    let resolved = resolve_canonical_target(target)?;
    let cwd = std::env::current_dir().ok();
    for root in protected_roots {
        let abs_lex = if root.is_absolute() {
            lexical_normalize(root)
        } else if let Some(ref c) = cwd {
            lexical_normalize(&c.join(root))
        } else {
            lexical_normalize(root)
        };
        if is_path_within(&resolved, &abs_lex) {
            return Err(AppError::new(
                "save_guard_protected_root",
                "Refusing to write output file inside a protected configuration or project root.",
            ));
        }
        if let Ok(canon_root) = fs::canonicalize(root).or_else(|_| resolve_canonical_target(root)) {
            if is_path_within(&resolved, &canon_root) {
                return Err(AppError::new(
                    "save_guard_protected_root",
                    "Refusing to write output file inside a protected configuration or project root.",
                ));
            }
        }
    }
    Ok(resolved)
}

pub fn atomic_write_utf8(target: &Path, content: &str) -> Result<(), AppError> {
    atomic_write_utf8_protected(target, &[], content)
}

pub fn atomic_write_utf8_protected(
    target: &Path,
    protected_roots: &[PathBuf],
    content: &str,
) -> Result<(), AppError> {
    // Validate BEFORE creating directories so a protected, symlinked, or `missing/../` target
    // never creates stray directories.
    let resolved = if !protected_roots.is_empty() {
        validate_save_target(target, protected_roots)?
    } else {
        resolve_canonical_target(target)?
    };
    let parent = resolved.parent().ok_or_else(|| {
        AppError::new(
            "save_write_failed",
            "Output file path has no parent directory.",
        )
    })?;
    fs::create_dir_all(parent).map_err(|_| {
        AppError::new(
            "save_write_failed",
            "Failed to create parent directory for output file.",
        )
    })?;
    if !protected_roots.is_empty() {
        let _ = validate_save_target(target, protected_roots)?;
    }
    if matches!(is_symlink_or_junction(parent), Ok(true)) {
        return Err(AppError::new(
            "save_guard_symlink",
            "Refusing to write output file through a symlinked parent directory.",
        ));
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let file_name = resolved
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("acg-save");
    let tmp_path = parent.join(format!(".{file_name}.tmp-{pid}-{nanos}"));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(AppError::new(
            "save_write_failed",
            "Failed to write temporary output file.",
        ));
    }

    if !protected_roots.is_empty() && validate_save_target(target, protected_roots).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(AppError::new(
            "save_guard_protected_root",
            "Refusing to write output file inside a protected root (concurrent path change).",
        ));
    }

    if fs::rename(&tmp_path, &resolved).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(AppError::new(
            "save_write_failed",
            "Failed to atomically move output file into place.",
        ));
    }
    Ok(())
}

/// Normalizes a CLI/API `--project` root: converts relative paths against CWD, resolves
/// OS-level root aliases (e.g. macOS `/var` -> `/private/var`) and symlinks on existing roots,
/// and strips Windows `\\?\` verbatim prefixes so containment & relative display stay consistent.
pub fn normalize_project_root(path: &Path) -> PathBuf {
    let abs = absolutize_with_cwd(path);
    let lex = lexical_normalize(&abs);
    if let Ok(canon) = fs::canonicalize(&lex) {
        return strip_verbatim_prefix(&canon);
    }
    lex
}

/// Normalizes a CLI/API `--root` user-config root while preserving leaf symlink/junction
/// detection so a symlinked user root still fails closed with `SymlinkSkipped`.
pub fn normalize_user_root(path: &Path) -> PathBuf {
    let abs = absolutize_with_cwd(path);
    let lex = lexical_normalize(&abs);
    if matches!(is_symlink_or_junction(&lex), Ok(true)) {
        if let (Some(parent), Some(name)) = (lex.parent(), lex.file_name()) {
            if let Ok(canon_parent) = fs::canonicalize(parent) {
                return strip_verbatim_prefix(&canon_parent).join(name);
            }
        }
        return lex;
    }
    if let Ok(canon) = fs::canonicalize(&lex) {
        return strip_verbatim_prefix(&canon);
    }
    lex
}

fn absolutize_with_cwd(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    }
}

/// Resolve a relative reference against `from_file`'s parent and check whether it stays inside `boundary_root`.
/// Always returns the normalized lexical path (never silently substituting a canonicalized symlink
/// target) so callers preserve `boundary_root` prefix parity across multi-hop includes and
/// `safe_read_utf8` still rejects intra-project symlinked targets fail-closed.
pub fn resolve_relative_checked(
    from_file: &Path,
    rel_target: &str,
    boundary_root: &Path,
) -> (PathBuf, bool) {
    let abs_from = absolutize_with_cwd(from_file);
    let abs_root = absolutize_with_cwd(boundary_root);
    let base_dir = abs_from.parent().unwrap_or(abs_root.as_path());
    let joined = base_dir.join(rel_target);
    let lex_resolved = lexical_normalize(&joined);
    let lex_root = lexical_normalize(&abs_root);
    let inside_lex = is_path_within(&lex_resolved, &lex_root);
    if !inside_lex {
        // Handle callers that mixed a canonicalized `from_file` with an uncanonicalized alias
        // `boundary_root` (e.g. macOS `/var/...` vs `/private/var/...`), without allowing escapes.
        if let Ok(c_root) = fs::canonicalize(&lex_root) {
            let c_root_clean = strip_verbatim_prefix(&c_root);
            if is_path_within(&lex_resolved, &c_root_clean) {
                if lex_resolved.exists() {
                    return match fs::canonicalize(&lex_resolved) {
                        Ok(c_target) => (lex_resolved, is_path_within(&c_target, &c_root)),
                        Err(_) => (lex_resolved, false),
                    };
                }
                return (lex_resolved, true);
            }
        }
        return (lex_resolved, false);
    }
    if lex_resolved.exists() {
        return match (fs::canonicalize(&lex_resolved), fs::canonicalize(&lex_root)) {
            (Ok(c_target), Ok(c_root)) => (lex_resolved, is_path_within(&c_target, &c_root)),
            _ => (lex_resolved, false),
        };
    }
    (lex_resolved, true)
}

/// Resolve an OpenCode `instructions[]` / `skills` local path against `cfg_base` (and optionally
/// `$HOME` for non-hermetic `Layer::User` configs), enforcing BOTH lexical AND canonical containment
/// so directory junctions/symlinks cannot read outside the allowed boundary and hermetic `--root`
/// scans never escape into the host `$HOME`.
pub fn resolve_opencode_local_path(
    entry: &str,
    cfg_base: &Path,
    is_user_layer: bool,
    hermetic_user_root: bool,
) -> (PathBuf, bool) {
    let abs_base = lexical_normalize(&absolutize_with_cwd(cfg_base));
    if let Some(rest) = entry.strip_prefix("~/") {
        let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
        else {
            return (PathBuf::from(entry), false);
        };
        let home_path = lexical_normalize(&PathBuf::from(&home));
        let lex_resolved = lexical_normalize(&home_path.join(rest));
        let allowed_roots: Vec<&Path> = if is_user_layer && !hermetic_user_root {
            vec![abs_base.as_path(), home_path.as_path()]
        } else {
            vec![abs_base.as_path()]
        };
        let inside = is_contained_lex_and_canon(&lex_resolved, &allowed_roots);
        return (lex_resolved, inside);
    }
    let lex_resolved = lexical_normalize(&abs_base.join(entry));
    let inside = is_contained_lex_and_canon(&lex_resolved, &[abs_base.as_path()]);
    (lex_resolved, inside)
}

fn is_contained_lex_and_canon(lex_resolved: &Path, allowed_roots: &[&Path]) -> bool {
    let lex_ok = allowed_roots.iter().any(|root| {
        if is_path_within(lex_resolved, root) {
            return true;
        }
        if let Ok(c_root) = fs::canonicalize(root) {
            let c_root_clean = strip_verbatim_prefix(&c_root);
            return is_path_within(lex_resolved, &c_root_clean);
        }
        false
    });
    if !lex_ok {
        return false;
    }
    if lex_resolved.exists() {
        return match fs::canonicalize(lex_resolved) {
            Ok(c_target) => allowed_roots.iter().any(|root| {
                fs::canonicalize(root)
                    .map(|c_root| is_path_within(&c_target, &c_root))
                    .unwrap_or(false)
            }),
            Err(_) => false,
        };
    }
    true
}

/// Component-stack lexical normalizer: never pops `Prefix`, `RootDir`, or `ParentDir` (`..`).
pub fn lexical_normalize(path: &Path) -> PathBuf {
    let mut stack: Vec<Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match stack.last() {
                Some(Component::Normal(_)) => {
                    stack.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                None | Some(Component::ParentDir) => {
                    stack.push(Component::ParentDir);
                }
                Some(Component::CurDir) => unreachable!(),
            },
            other => stack.push(other),
        }
    }
    let mut out = PathBuf::new();
    for comp in stack {
        out.push(comp.as_os_str());
    }
    out
}
