pub mod antigravity;
pub mod claude;
pub mod opencode;
mod union;

use std::path::{Path, PathBuf};

use crate::config::AcgConfig;
use crate::fs_safe::{self, ReadBudget, WalkCache};
use crate::model::{
    ArtifactKind, ContextIr, Layer, LoadedFile, PathBase, Runtime, RuntimeSelect, Scope, SkipCode,
    SkipEntry,
};
use crate::parse::json::{parse_json_config_with_empty_object, JsonMode, JsonNode, JsonValue};

#[derive(Debug, Clone)]
pub struct AdapterRequest {
    pub runtime_select: RuntimeSelect,
    pub runtime_profile_override: Option<String>,
    pub project_root: PathBuf,
    pub user_root_override: Option<PathBuf>,
    pub ancestor_stop_root: Option<PathBuf>,
    pub scope: Scope,
    pub no_mcp: bool,
}

impl AdapterRequest {
    fn initial_context(&self, runtime: Runtime, unmeasured: &[&str]) -> ContextIr {
        let profile = self
            .runtime_profile_override
            .as_deref()
            .unwrap_or_else(|| runtime.default_profile());
        let mut skips = Vec::new();
        if self.no_mcp {
            skips.push(SkipEntry::new(
                SkipCode::McpDisabledByFlag,
                None,
                "MCP discovery disabled via --no-mcp.",
            ));
        }
        ContextIr {
            runtime,
            runtime_profile: profile.to_owned(),
            path_base: match self.scope {
                Scope::User => PathBase::Root,
                Scope::Project | Scope::Effective => PathBase::Project,
            },
            project_root: self.project_root.clone(),
            user_root: self
                .user_root_override
                .clone()
                .or_else(|| default_user_config_root(runtime)),
            user_home: if self.user_root_override.is_none() {
                std::env::var_os("HOME")
                    .or_else(|| std::env::var_os("USERPROFILE"))
                    .map(PathBuf::from)
            } else {
                None
            },
            rules: Vec::new(),
            skills: Vec::new(),
            other_files: Vec::new(),
            included_files: Vec::new(),
            primary_included_depths: Vec::new(),
            config_include_issues: Vec::new(),
            security_union_files: Vec::new(),
            skips,
            unmeasured_sources: unmeasured.iter().map(|s| s.to_string()).collect(),
            mcp_configured_active_count: 0,
            mcp_deferred_by_default: true,
            mcp_static_est_token_range: [0, 0],
            agent_modeled_bytes: 0,
            claude_skill_max_desc_chars: claude::DEFAULT_CLAUDE_SKILL_DESC_CHARS,
            claude_commands: Vec::new(),
            forced_incomplete: false,
            total_discovered_candidates: 0,
        }
    }
}

/// Antigravity and Claude share the strict `mcpServers` schema, but their
/// diagnostics are part of the individual adapters' output contracts.
fn load_mcp_servers(
    path: &Path,
    rel: String,
    boundary_root: &Path,
    layer: Layer,
    budget: &mut ReadBudget,
    ir: &mut ContextIr,
) {
    ir.total_discovered_candidates += 1;
    let read = match fs_safe::safe_read_utf8(path, &rel, budget) {
        Ok(read) => read,
        Err(skip) => {
            ir.skips.push(skip);
            return;
        }
    };
    let (invalid_root, parse_error) = match ir.runtime {
        Runtime::Claude => (
            "Claude MCP config root must be an object.",
            "Claude MCP config error",
        ),
        _ => (
            "mcp_config.json root must be a JSON object.",
            "mcp_config.json parse error",
        ),
    };
    match parse_json_config_with_empty_object(&read.content, JsonMode::Strict, layer == Layer::User)
        .map(|node| node.value)
    {
        Ok(JsonValue::Object(obj)) => {
            if let Some(servers) = obj.get("mcpServers").and_then(JsonNode::as_object) {
                ir.mcp_configured_active_count += servers
                    .values()
                    .filter(|srv| {
                        srv.as_object()
                            .and_then(|m| m.get("disabled"))
                            .and_then(JsonNode::as_bool)
                            != Some(true)
                    })
                    .count() as u64;
            }
        }
        Ok(_) => ir.skips.push(SkipEntry::new(
            SkipCode::MalformedTargetJson,
            Some(rel.clone()),
            invalid_root,
        )),
        Err(err) => ir.skips.push(SkipEntry::new(
            err.kind.to_skip_code(),
            Some(rel.clone()),
            format!("{parse_error} at {}:{}: {}", err.line, err.col, err.message),
        )),
    }
    ir.other_files.push(LoadedFile {
        abs_path: path.to_path_buf(),
        rel_path: rel,
        boundary_root: boundary_root.to_path_buf(),
        layer,
        kind: ArtifactKind::McpConfig,
        raw_bytes_len: read.raw_bytes_len,
        content: read.content,
        line_count: read.line_count,
    });
}

/// Computes a deterministic, unambiguous display path for findings and skips.
/// In `Effective` scope, User-layer files are prefixed with `user/` (valid POSIX/SARIF relative URI)
/// and ancestor Project-layer files above `project_root` use `../` relative paths.
pub fn display_rel_path(path: &Path, base: &Path, layer: Layer, scope: Scope) -> String {
    let raw_rel = fs_safe::normalize_rel_path(path, base);
    if scope == Scope::Effective {
        if layer == Layer::User {
            return format!("user/{raw_rel}");
        }
        if !fs_safe::is_path_within(path, base) {
            if let Some(anc) = relative_from_base(path, base) {
                return anc;
            }
        }
    }
    raw_rel
}

/// Computes a `../`-prefixed relative path when `target` is in an ancestor of `base`.
fn relative_from_base(target: &Path, base: &Path) -> Option<String> {
    let t_comps = fs_safe::normalize_for_containment(target);
    let b_comps = fs_safe::normalize_for_containment(base);
    let mut common = 0usize;
    while common < t_comps.len() && common < b_comps.len() && t_comps[common] == b_comps[common] {
        common += 1;
    }
    if common == 0 {
        return None;
    }
    let up = b_comps.len() - common;
    let mut parts: Vec<String> = Vec::with_capacity(up + (t_comps.len() - common));
    for _ in 0..up {
        parts.push("..".to_string());
    }
    let orig_t: Vec<String> = target
        .components()
        .filter_map(|c| match c {
            std::path::Component::Prefix(p) => Some(p.as_os_str().to_string_lossy().into_owned()),
            std::path::Component::RootDir => Some("/".to_string()),
            std::path::Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            std::path::Component::ParentDir => Some("..".to_string()),
            std::path::Component::CurDir => None,
        })
        .collect();
    if orig_t.len() == t_comps.len() {
        for part in &orig_t[common..] {
            parts.push(part.clone());
        }
    } else {
        for part in &t_comps[common..] {
            parts.push(part.to_string_lossy().into_owned());
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Deterministic `--runtime auto` precedence (Rev 8 §6.2).
fn runtime_detected(project_root: &Path, runtime: Runtime) -> bool {
    match runtime {
        Runtime::Claude => {
            project_root.join(".mcp.json").exists()
                || project_root.join("CLAUDE.md").exists()
                || project_root.join(".claude").is_dir()
        }
        Runtime::OpenCode => {
            project_root.join("opencode.json").exists()
                || project_root.join("opencode.jsonc").exists()
                || project_root.join(".opencode").is_dir()
        }
        Runtime::Antigravity => {
            project_root.join("GEMINI.md").exists()
                || project_root.join(".agents").is_dir()
                || project_root.join(".agent").is_dir()
                || project_root.join("_agents").is_dir()
                || project_root.join("_agent").is_dir()
                || project_root.join("AGENTS.md").exists()
        }
    }
}

/// Detects configuration markers for tools outside v1.0.0's three modeled profiles.
/// Does NOT treat `AGENTS.md` as a Codex-only marker because Antigravity and OpenCode also use it.
fn detect_unsupported_runtimes(project_root: &Path) -> Vec<&'static str> {
    let mut found = Vec::new();
    if project_root.join(".cursorrules").exists()
        || project_root.join(".cursor").join("rules").is_dir()
        || project_root.join(".cursor").join("mcp.json").exists()
    {
        found.push("cursor");
    }
    if project_root
        .join(".github")
        .join("copilot-instructions.md")
        .exists()
        || project_root.join(".github").join("instructions").is_dir()
    {
        found.push("copilot");
    }
    if project_root.join(".codex").is_dir() {
        found.push("codex");
    }
    found
}

/// Checks whether any path component strictly below `cfg_base` (or `$HOME` for non-hermetic
/// user-layer `~/` entries) is a symlink or NTFS junction.
pub(crate) fn has_opencode_symlink_or_junction(
    entry: &str,
    resolved: &Path,
    cfg_base: &Path,
    is_user_layer: bool,
    hermetic_user_root: bool,
) -> bool {
    if fs_safe::has_symlink_or_junction_component_within(resolved, cfg_base) {
        return true;
    }
    if entry.starts_with("~/") && is_user_layer && !hermetic_user_root {
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            return fs_safe::has_symlink_or_junction_component_within(resolved, Path::new(&home));
        }
    }
    false
}

pub fn detect_runtime(project_root: &Path) -> Runtime {
    if runtime_detected(project_root, Runtime::Claude) {
        return Runtime::Claude;
    }
    if runtime_detected(project_root, Runtime::OpenCode) {
        return Runtime::OpenCode;
    }
    if runtime_detected(project_root, Runtime::Antigravity) {
        return Runtime::Antigravity;
    }
    Runtime::Antigravity
}

pub fn load_context_ir(req: &AdapterRequest, cfg: &AcgConfig) -> ContextIr {
    let runtime = match req.runtime_select {
        RuntimeSelect::Auto => detect_runtime(&req.project_root),
        RuntimeSelect::Explicit(rt) => rt,
    };

    let mut budget = ReadBudget::new();
    let mut walk_cache = WalkCache::new();
    let mut ir = match runtime {
        Runtime::Antigravity => {
            antigravity::load_antigravity(req, cfg, &mut budget, &mut walk_cache)
        }
        Runtime::Claude => claude::load_claude(req, cfg, &mut budget, &mut walk_cache),
        Runtime::OpenCode => opencode::load_opencode(req, cfg, &mut budget, &mut walk_cache),
    };

    // P0-1 / P0-2 / P0-3: ALWAYS run R09 over the union of all 3 runtimes' in-scope artifacts
    // (including cross-runtime include/import/instruction targets and all 3 user roots).
    union::populate_three_runtime_security_union(&mut ir, req, cfg, &mut budget, &mut walk_cache);

    if matches!(req.runtime_select, RuntimeSelect::Auto) {
        let mut unevaluated: Vec<Runtime> = Vec::new();
        for rt in [Runtime::Antigravity, Runtime::Claude, Runtime::OpenCode] {
            if rt != runtime && runtime_detected(&req.project_root, rt) {
                unevaluated.push(rt);
            }
        }
        if !unevaluated.is_empty() {
            ir.forced_incomplete = true;
            for rt in unevaluated {
                ir.unmeasured_sources
                    .push(format!("unevaluated_profile:{}", rt.as_str()));
            }
        }
        for unsupported in detect_unsupported_runtimes(&req.project_root) {
            ir.unmeasured_sources
                .push(format!("unsupported_runtime_detected:{unsupported}"));
        }
    }

    ir
}

/// Inspect the root itself before any reader constructs paths beneath it.
/// An absent optional configuration directory is normal.
fn user_root_available(root: &Path, label: Option<&str>, skips: &mut Vec<SkipEntry>) -> bool {
    let (code, reason) = match std::fs::symlink_metadata(root) {
        Ok(meta) if fs_safe::is_meta_symlink_or_junction(root, &meta) => (
            SkipCode::SymlinkSkipped,
            "Skipped symlink or junction at user configuration root.",
        ),
        Ok(meta) => return meta.is_dir(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => (
            SkipCode::UnreadableFile,
            "Unable to inspect user configuration root.",
        ),
    };
    skips.push(SkipEntry::new(
        code,
        Some(label.unwrap_or(".").to_owned()),
        reason,
    ));
    false
}

pub fn default_user_config_root(runtime: Runtime) -> Option<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    Some(match runtime {
        Runtime::Antigravity => home.join(".gemini").join("config"),
        Runtime::Claude => home.join(".claude"),
        Runtime::OpenCode => home.join(".config").join("opencode"),
    })
}

pub(crate) fn default_user_config_files() -> Vec<PathBuf> {
    let Some(home) = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
    else {
        return Vec::new();
    };
    vec![
        home.join(".gemini").join("GEMINI.md"),
        home.join(".gemini").join("AGENTS.md"),
        home.join(".claude.json"),
    ]
}

pub(crate) fn file_name_eq_ascii(path: &Path, expected: &str) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(expected))
}

pub(crate) fn has_md_extension_ascii(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("md"))
}
