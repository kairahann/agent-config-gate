use std::fs;
use std::path::{Path, PathBuf};

use crate::model::{SkipCode, SkipEntry};

use super::{is_meta_symlink_or_junction, is_symlink_or_junction, normalize_rel_path, MAX_FILES};

const MAX_NESTED_DEPTH: usize = 32;
const MAX_NESTED_DIRS_VISITED: usize = 20_000;

const ALWAYS_SKIPPED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "dist",
    "build",
    "out",
    ".next",
    ".nuxt",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".gradle",
    ".idea",
    ".vscode",
    "vendor",
    "logs",
    ".cache",
    "coverage",
    "tmp",
    ".turbo",
];

const ROOT_EXCLUDED_NON_SOURCE_DIRS: &[&str] = &["tests", "fixtures", "examples"];

const AGENT_CONFIG_DIRS: &[&str] = &[
    ".agents",
    ".agent",
    "_agents",
    "_agent",
    ".claude",
    ".opencode",
    ".cursor",
];

#[derive(Debug, Default, Clone)]
pub struct NestedConfigDiscovery {
    pub files: Vec<PathBuf>,
    pub config_dirs: Vec<PathBuf>,
}

fn is_nested_agent_config_file(name: &str) -> bool {
    name.eq_ignore_ascii_case("AGENTS.md")
        || name.eq_ignore_ascii_case("GEMINI.md")
        || name.eq_ignore_ascii_case("CLAUDE.md")
        || name.eq_ignore_ascii_case("CLAUDE.local.md")
        || name.eq_ignore_ascii_case(".mcp.json")
        || name.eq_ignore_ascii_case("opencode.json")
        || name.eq_ignore_ascii_case("opencode.jsonc")
        || name.eq_ignore_ascii_case(".cursorrules")
}

fn is_agent_config_dir(name: &str) -> bool {
    AGENT_CONFIG_DIRS
        .iter()
        .any(|d| d.eq_ignore_ascii_case(name))
}

fn should_skip_dir(name: &str, depth: usize) -> bool {
    if ALWAYS_SKIPPED_DIRS.contains(&name) {
        return true;
    }
    if depth == 1 && (ROOT_EXCLUDED_NON_SOURCE_DIRS.contains(&name) || name == "agents") {
        return true;
    }
    if name.starts_with('.') {
        return true;
    }
    false
}

/// Config-aware iterative nested project discovery for monorepos and nested packages.
/// Walks non-build source subdirectories up to `MAX_NESTED_DEPTH` (32) / `MAX_NESTED_DIRS_VISITED` (20,000)
/// without counting ordinary source files against `MAX_FILES` or failing closed on non-config symlinks,
/// while failing closed on unreadable directories (`UnreadableFile`), depth/directory cap exhaustion
/// (`MaxDepthCap`), and every discovered agent config file and nested agent config directory.
pub fn discover_nested_agent_configs(
    project_root: &Path,
    include_config_dirs: bool,
    skips: &mut Vec<SkipEntry>,
) -> NestedConfigDiscovery {
    discover_nested_agent_configs_with_limits(
        project_root,
        include_config_dirs,
        MAX_NESTED_DEPTH,
        MAX_NESTED_DIRS_VISITED,
        skips,
    )
}

fn discover_nested_agent_configs_with_limits(
    project_root: &Path,
    include_config_dirs: bool,
    max_depth: usize,
    max_dirs_visited: usize,
    skips: &mut Vec<SkipEntry>,
) -> NestedConfigDiscovery {
    let mut out = NestedConfigDiscovery::default();
    let mut dirs_visited = 0usize;
    let mut config_cap_emitted = false;
    let mut depth_cap_emitted = false;

    let mut stack: Vec<(PathBuf, usize)> = vec![(project_root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if config_cap_emitted {
            break;
        }
        if dirs_visited >= max_dirs_visited {
            skips.push(SkipEntry::new(
                SkipCode::MaxDepthCap,
                Some(normalize_rel_path(&dir, project_root)),
                format!(
                    "Nested config discovery exceeded directory traversal cap ({max_dirs_visited})."
                ),
            ));
            break;
        }
        dirs_visited += 1;

        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => {
                skips.push(SkipEntry::new(
                    SkipCode::UnreadableFile,
                    Some(normalize_rel_path(&dir, project_root)),
                    "Unable to read nested directory entries.",
                ));
                continue;
            }
        };

        let child_depth = depth + 1;
        let mut entries: Vec<(String, PathBuf, Option<fs::FileType>)> = Vec::new();
        let mut entry_err_emitted = false;
        for item in rd {
            match item {
                Ok(entry) => {
                    let os_name = entry.file_name();
                    let ft = entry.file_type().ok();
                    if let Some(name) = os_name.to_str() {
                        if depth == 0 {
                            if is_agent_config_dir(name)
                                || ft.is_some_and(|t| !t.is_dir() && !t.is_symlink())
                            {
                                continue;
                            }
                            if should_skip_dir(name, child_depth)
                                || ft.is_some_and(|t| !t.is_dir() || t.is_symlink())
                            {
                                continue;
                            }
                        } else {
                            let is_cfg_dir = is_agent_config_dir(name);
                            let is_cfg_file = !is_cfg_dir && is_nested_agent_config_file(name);
                            if !is_cfg_dir
                                && !is_cfg_file
                                && (should_skip_dir(name, child_depth)
                                    || ft.is_some_and(|t| !t.is_dir() || t.is_symlink()))
                            {
                                continue;
                            }
                        }
                        entries.push((name.to_owned(), entry.path(), ft));
                    } else if ft.map_or(true, |t| t.is_dir() && !t.is_symlink()) {
                        entries.push((os_name.to_string_lossy().into_owned(), entry.path(), ft));
                    }
                }
                Err(_) => {
                    if !entry_err_emitted {
                        entry_err_emitted = true;
                        skips.push(SkipEntry::new(
                            SkipCode::UnreadableFile,
                            Some(normalize_rel_path(&dir, project_root)),
                            "Unable to read an entry inside nested directory.",
                        ));
                    }
                }
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut child_dirs: Vec<(PathBuf, usize)> = Vec::new();
        for (name, path, cached_ft) in entries {
            if config_cap_emitted {
                break;
            }
            // Root-level files and root-level dot-dirs are already handled by top-level scans.
            if depth == 0 && (is_agent_config_dir(&name) || !is_entry_dir_or_link(&path, cached_ft))
            {
                continue;
            }

            if depth >= 1 && is_agent_config_dir(&name) {
                if !include_config_dirs {
                    continue;
                }
                match is_symlink_or_junction(&path) {
                    Ok(true) => {
                        skips.push(SkipEntry::new(
                            SkipCode::SymlinkSkipped,
                            Some(normalize_rel_path(&path, project_root)),
                            "Skipped symlink/junction nested configuration directory.",
                        ));
                    }
                    Ok(false) => {
                        if path.is_dir() {
                            out.config_dirs.push(path);
                        } else {
                            skips.push(SkipEntry::new(
                                SkipCode::UnreadableFile,
                                Some(normalize_rel_path(&path, project_root)),
                                "Expected directory for nested agent configuration path, found non-directory entry.",
                            ));
                        }
                    }
                    Err(code) => {
                        skips.push(SkipEntry::new(
                            code,
                            Some(normalize_rel_path(&path, project_root)),
                            "Unable to inspect nested configuration directory metadata.",
                        ));
                    }
                }
                continue;
            }

            if depth >= 1 && is_nested_agent_config_file(&name) {
                let is_dir_only = cached_ft
                    .as_ref()
                    .map(|ft| ft.is_dir() && !ft.is_symlink())
                    .unwrap_or_else(|| {
                        fs::symlink_metadata(&path)
                            .map(|m| {
                                m.file_type().is_dir() && !is_meta_symlink_or_junction(&path, &m)
                            })
                            .unwrap_or(false)
                    });
                if !is_dir_only {
                    if out.files.len() >= MAX_FILES {
                        if !config_cap_emitted {
                            config_cap_emitted = true;
                            skips.push(SkipEntry::new(
                                SkipCode::MaxFilesCap,
                                Some(normalize_rel_path(&path, project_root)),
                                format!(
                                    "Exceeded scan-wide max_files discovery cap ({MAX_FILES})."
                                ),
                            ));
                        }
                        break;
                    }
                    out.files.push(path);
                    continue;
                }
            }

            if should_skip_dir(&name, child_depth) {
                continue;
            }

            // Only descend into real non-symlink directories (silently skip symlinks on non-config dirs).
            let is_real_dir = match cached_ft {
                Some(ft) if ft.is_symlink() => false,
                Some(ft) if ft.is_dir() => !matches!(is_symlink_or_junction(&path), Ok(true)),
                Some(_) => false,
                None => fs::symlink_metadata(&path)
                    .map(|m| m.file_type().is_dir() && !is_meta_symlink_or_junction(&path, &m))
                    .unwrap_or(false),
            };
            if is_real_dir {
                if child_depth > max_depth {
                    if !depth_cap_emitted {
                        depth_cap_emitted = true;
                        skips.push(SkipEntry::new(
                            SkipCode::MaxDepthCap,
                            Some(normalize_rel_path(&path, project_root)),
                            format!(
                                "Nested config discovery exceeded maximum directory depth ({max_depth})."
                            ),
                        ));
                    }
                    continue;
                }
                child_dirs.push((path, child_depth));
            }
        }

        // Push in reverse sorted order so stack pop visits directories in deterministic lexical order.
        for child in child_dirs.into_iter().rev() {
            stack.push(child);
        }
    }

    out.files.sort();
    out.config_dirs.sort();
    out
}

fn is_entry_dir_or_link(path: &Path, cached_ft: Option<fs::FileType>) -> bool {
    match cached_ft {
        Some(ft) => ft.is_dir() || ft.is_symlink(),
        None => fs::symlink_metadata(path)
            .map(|m| m.file_type().is_dir() || m.file_type().is_symlink())
            .unwrap_or(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_dir_cap_emits_fail_closed_skip() {
        let tmp = std::env::temp_dir().join(format!("acg-nested-dircap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        for i in 0..8 {
            fs::create_dir_all(tmp.join(format!("pkg{i}"))).unwrap();
        }
        let mut skips = Vec::new();
        let _ = discover_nested_agent_configs_with_limits(&tmp, true, 32, 4, &mut skips);
        assert!(
            skips
                .iter()
                .any(|s| s.code == SkipCode::MaxDepthCap && s.security_relevant),
            "Expected security-relevant MaxDepthCap skip on dir cap: {skips:?}"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn nested_unreadable_root_emits_unreadable_skip() {
        let missing =
            std::env::temp_dir().join(format!("acg-nested-missing-dir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&missing);
        let mut skips = Vec::new();
        let _ = discover_nested_agent_configs_with_limits(&missing, true, 32, 100, &mut skips);
        assert!(
            skips
                .iter()
                .any(|s| s.code == SkipCode::UnreadableFile && s.security_relevant),
            "Expected security-relevant UnreadableFile skip on read_dir error: {skips:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn nested_chmod_000_subdir_emits_unreadable_skip() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = std::env::temp_dir().join(format!("acg-nested-chmod000-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let locked = tmp.join("locked");
        fs::create_dir_all(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

        let mut skips = Vec::new();
        let _ = discover_nested_agent_configs_with_limits(&tmp, true, 32, 100, &mut skips);

        let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o755));
        let _ = fs::remove_dir_all(&tmp);

        // When running as root in some containers chmod 000 may still be readable; only assert if non-root.
        if std::env::var("USER").ok().as_deref() != Some("root") {
            assert!(
                skips
                    .iter()
                    .any(|s| s.code == SkipCode::UnreadableFile && s.security_relevant),
                "Expected UnreadableFile skip on chmod 000 subdir: {skips:?}"
            );
        }
    }
}
