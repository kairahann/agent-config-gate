use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::model::SkipCode;

use super::save::lexical_normalize;

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
#[cfg(windows)]
const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
#[cfg(windows)]
const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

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

pub fn find_git_root(start: &Path) -> Option<PathBuf> {
    let mut cur = start;
    for _ in 0..=super::MAX_DEPTH {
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
