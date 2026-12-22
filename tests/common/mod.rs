#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const SPLIT_MARKER: &[u8] = b"[[ACG_SPLIT]]";
static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Guard holding a materialized temporary fixture directory (auto-removed on drop).
pub struct MaterializedFixture {
    path: PathBuf,
    temp_root: Option<PathBuf>,
}

impl MaterializedFixture {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for MaterializedFixture {
    fn drop(&mut self) {
        if let Some(ref root) = self.temp_root {
            let _ = fs::remove_dir_all(root);
        }
    }
}

/// If any file under `src_dir` contains `[[ACG_SPLIT]]` synthetic-token split markers,
/// copies the tree to an isolated temp directory while stripping the marker bytes (preserving
/// non-UTF-8 binary fixtures verbatim). Otherwise returns `src_dir` directly with zero I/O copy.
pub fn materialize_fixture_dir(src_dir: &Path, label: &str) -> MaterializedFixture {
    if !dir_contains_marker(src_dir) {
        return MaterializedFixture {
            path: src_dir.to_path_buf(),
            temp_root: None,
        };
    }

    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_root =
        std::env::temp_dir().join(format!("acg-mat-{label}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_root);
    let dst_dir = temp_root.join("project");
    copy_and_strip_marker(src_dir, &dst_dir);
    MaterializedFixture {
        path: dst_dir,
        temp_root: Some(temp_root),
    }
}

fn dir_contains_marker(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            if dir_contains_marker(&p) {
                return true;
            }
        } else if p.is_file() {
            if let Ok(bytes) = fs::read(&p) {
                if bytes.windows(SPLIT_MARKER.len()).any(|w| w == SPLIT_MARKER) {
                    return true;
                }
            }
        }
    }
    false
}

fn copy_and_strip_marker(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create materialized fixture dir");
    for ent in fs::read_dir(src).expect("read fixture dir").flatten() {
        let sp = ent.path();
        let dp = dst.join(ent.file_name());
        if sp.is_dir() {
            copy_and_strip_marker(&sp, &dp);
        } else if sp.is_file() {
            let raw = fs::read(&sp).expect("read fixture file");
            let cleaned = strip_marker_bytes(&raw);
            fs::write(&dp, cleaned).expect("write materialized fixture file");
        }
    }
}

fn strip_marker_bytes(raw: &[u8]) -> Vec<u8> {
    if raw.len() < SPLIT_MARKER.len() {
        return raw.to_vec();
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if i + SPLIT_MARKER.len() <= raw.len() && &raw[i..i + SPLIT_MARKER.len()] == SPLIT_MARKER {
            i += SPLIT_MARKER.len();
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

pub fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("acg-{prefix}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

pub fn write_file(base: &Path, rel: &str, content: &str) {
    let p = base.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, content).unwrap();
}

pub fn run_args(args: &[&str]) -> (i32, String, String) {
    let os_args: Vec<std::ffi::OsString> = args.iter().map(std::ffi::OsString::from).collect();
    let ex = acg::cli::run_with_args(&os_args);
    (ex.exit_code, ex.stdout, ex.stderr)
}

pub fn run_check(project: &Path, root: &Path) -> (i32, String) {
    let p_str = project.to_string_lossy().into_owned();
    let r_str = root.to_string_lossy().into_owned();
    let (rc, out, err) = run_args(&[
        "check",
        "--project",
        &p_str,
        "--root",
        &r_str,
        "--scope",
        "project",
        "--format",
        "json",
    ]);
    (rc, format!("{out}{err}"))
}

pub fn check_hook_command(root: &Path, label: &str, command: &str) -> (i32, String) {
    let p_dir = temp_dir(&format!("hook-{label}"));
    let payload = format!(
        "{{\n  \"hooks\": {{ \"PreToolUse\": [{{ \"command\": \"{}\" }}] }}\n}}\n",
        command.replace('\\', "\\\\").replace('"', "\\\"")
    );
    write_file(&p_dir, ".claude/settings.json", &payload);
    let result = run_check(&p_dir, root);
    let _ = fs::remove_dir_all(&p_dir);
    result
}

pub fn check_permission_entry(root: &Path, label: &str, entry: &str) -> (i32, String) {
    let p_dir = temp_dir(&format!("perm-{label}"));
    let payload = format!(
        "{{\n  \"permissions\": {{\n    \"allow\": [\"{}\"]\n  }}\n}}\n",
        entry.replace('\\', "\\\\").replace('"', "\\\"")
    );
    write_file(&p_dir, ".claude/settings.json", &payload);
    let result = run_check(&p_dir, root);
    let _ = fs::remove_dir_all(&p_dir);
    result
}

pub fn check_mcp_content(root: &Path, label: &str, content: &str) -> (i32, String) {
    let p_dir = temp_dir(&format!("mcp-{label}"));
    write_file(&p_dir, ".mcp.json", content);
    let result = run_check(&p_dir, root);
    let _ = fs::remove_dir_all(&p_dir);
    result
}

pub fn scan_mcp_content(root: &Path, label: &str, content: &str) -> (i32, String) {
    let p_dir = temp_dir(&format!("mcp-scan-{label}"));
    write_file(&p_dir, ".mcp.json", content);
    let p_str = p_dir.to_string_lossy().into_owned();
    let r_str = root.to_string_lossy().into_owned();
    let (rc, out, err) = run_args(&[
        "scan",
        "--project",
        &p_str,
        "--root",
        &r_str,
        "--scope",
        "project",
        "--format",
        "json",
    ]);
    let _ = fs::remove_dir_all(&p_dir);
    (rc, format!("{out}{err}"))
}
