use std::collections::BTreeMap;
use std::env;
use std::path::Path;

use crate::config::AcgConfig;
use crate::model::{
    ArtifactKind, Category, ContextIr, Finding, Layer, LoadedFile, Range, RelatedLocation,
    SavingsScope, Severity,
};
use crate::parse::json::{parse_json, JsonMode, JsonNode};
use crate::rules::make_fingerprint;

pub const MCP_CATALOG_STAMP: &str = "catalog-2026.12";

struct CatalogEntry {
    tokens: &'static [&'static str],
    min_tok: u64,
    max_tok: u64,
    is_browser: bool,
    hint: Option<&'static str>,
}

const CATALOG: &[CatalogEntry] = &[
    CatalogEntry {
        tokens: &["github"],
        min_tok: 4_000,
        max_tok: 14_000,
        is_browser: false,
        hint: Some("Restrict GitHub MCP with --toolsets or --read-only to cut schema overhead."),
    },
    CatalogEntry {
        tokens: &["playwright"],
        min_tok: 2_500,
        max_tok: 6_500,
        is_browser: true,
        hint: None,
    },
    CatalogEntry {
        tokens: &["puppeteer"],
        min_tok: 1_800,
        max_tok: 4_500,
        is_browser: true,
        hint: None,
    },
    CatalogEntry {
        tokens: &["chrome", "devtools"],
        min_tok: 2_500,
        max_tok: 6_500,
        is_browser: true,
        hint: None,
    },
    CatalogEntry {
        tokens: &["postgres"],
        min_tok: 800,
        max_tok: 2_500,
        is_browser: false,
        hint: Some("Consider --read-only when querying production databases via MCP."),
    },
    CatalogEntry {
        tokens: &["sqlite"],
        min_tok: 600,
        max_tok: 1_800,
        is_browser: false,
        hint: None,
    },
    CatalogEntry {
        tokens: &["filesystem"],
        min_tok: 1_200,
        max_tok: 3_000,
        is_browser: false,
        hint: None,
    },
    CatalogEntry {
        tokens: &["notion"],
        min_tok: 2_000,
        max_tok: 6_000,
        is_browser: false,
        hint: None,
    },
    CatalogEntry {
        tokens: &["linear"],
        min_tok: 2_000,
        max_tok: 5_500,
        is_browser: false,
        hint: None,
    },
    CatalogEntry {
        tokens: &["supabase"],
        min_tok: 3_000,
        max_tok: 9_000,
        is_browser: false,
        hint: Some("Consider scoping Supabase MCP with --read-only or limited tool groups."),
    },
];

const DEFAULT_UNKNOWN_MIN_TOK: u64 = 500;
const DEFAULT_UNKNOWN_MAX_TOK: u64 = 2_000;

#[derive(Debug, Clone)]
pub struct McpAnalysisResult {
    pub est_token_range: [u64; 2],
    pub active_count: u64,
}

/// R04: MCP static catalog tax, cross-layer server-name shadowing, active server cap,
/// host-local PATH check (file-only + PATHEXT, B4), catalog-known hints, and duplicate browser servers.
pub fn run_r04(
    ir: &ContextIr,
    cfg: &AcgConfig,
    no_path_probe: bool,
    strict_path: bool,
    findings: &mut Vec<Finding>,
) -> McpAnalysisResult {
    // Resolve effective server definitions with cross-layer shadowing (User -> Project override by name).
    let mut effective_servers: BTreeMap<String, (&LoadedFile, ParsedServer)> = BTreeMap::new();
    for file in &ir.other_files {
        if file.kind != ArtifactKind::McpConfig {
            continue;
        }
        let low = file.rel_path.to_ascii_lowercase();
        let mode = if low.ends_with(".jsonc") || low.ends_with("opencode.json") {
            JsonMode::Jsonc
        } else {
            JsonMode::Strict
        };
        let Ok(root) = parse_json(&file.content, mode) else {
            continue;
        };
        let Some(obj) = root.as_object() else {
            continue;
        };

        for srv in collect_mcp_servers(obj, ir.mcp_deferred_by_default) {
            effective_servers.insert(srv.name.clone(), (file, srv));
        }
    }

    let mut min_total: u64 = 0;
    let mut max_total: u64 = 0;
    let mut eager_max_total: u64 = 0;
    let mut active_count: u64 = 0;
    let mut browser_servers: Vec<(String, String, Range)> = Vec::new();
    let mut active_locations: Vec<RelatedLocation> = Vec::new();
    let mut ord_by_file: BTreeMap<String, usize> = BTreeMap::new();

    for (file, srv) in effective_servers.values() {
        if srv.disabled {
            continue;
        }
        let safe_name = sanitize_server_label(&srv.name);
        active_count += 1;
        active_locations.push(RelatedLocation {
            file: file.rel_path.clone(),
            range: Some(srv.range),
            message: format!("Active MCP server '{safe_name}'"),
        });

        let matched = match_catalog(&srv.name, srv.command.as_deref(), &srv.args);
        let (smin, smax) = matched
            .map(|c| (c.min_tok, c.max_tok))
            .unwrap_or((DEFAULT_UNKNOWN_MIN_TOK, DEFAULT_UNKNOWN_MAX_TOK));
        min_total = min_total.saturating_add(smin);
        max_total = max_total.saturating_add(smax);
        if !srv.deferred {
            eager_max_total = eager_max_total.saturating_add(smax);
        }

        if let Some(cat) = matched {
            if cat.is_browser {
                browser_servers.push((safe_name.clone(), file.rel_path.clone(), srv.range));
            }
            if let Some(hint) = cat.hint {
                let has_opt = srv
                    .args
                    .iter()
                    .any(|a| a.contains("--read-only") || a.contains("--toolsets"));
                if !has_opt {
                    let ord = next_file_ord(&mut ord_by_file, &file.rel_path);
                    findings.push(Finding {
                        rule_id: "R04".to_string(),
                        fingerprint: make_fingerprint(
                            "R04",
                            file.layer,
                            Some(&file.rel_path),
                            &format!("catalog_hint:{safe_name}"),
                            ord,
                        ),
                        severity: Severity::Info,
                        category: Category::Mcp,
                        layer: file.layer,
                        file: Some(file.rel_path.clone()),
                        range: Some(srv.range),
                        related_locations: Vec::new(),
                        matched_bytes: 0,
                        est_save_bytes: 0,
                        savings_scope: SavingsScope::None,
                        message: format!(
                            "Catalog-known MCP server '{safe_name}' ({MCP_CATALOG_STAMP} est. {smin}-{smax} tokens): {hint}"
                        ),
                        suggestion: hint.to_string(),
                        suppressed: false,
                        byte_span: None,
                    });
                }
            }
        }

        // Host-local PATH / PATHEXT executable check (skip shell strings / ~ / $VAR unless --strict-path)
        if !no_path_probe {
            if let Some(ref cmd) = srv.command {
                if !strict_path && is_shell_or_env_command(cmd) {
                    continue;
                }
                if !is_executable_file_available(cmd, &file.abs_path) {
                    let ord = next_file_ord(&mut ord_by_file, &file.rel_path);
                    let safe_cmd = sanitize_cmd_label(cmd);
                    findings.push(Finding {
                        rule_id: "R04".to_string(),
                        fingerprint: make_fingerprint(
                            "R04",
                            file.layer,
                            Some(&file.rel_path),
                            &format!("path_missing:{safe_name}"),
                            ord,
                        ),
                        severity: if strict_path {
                            Severity::Warn
                        } else {
                            Severity::Info
                        },
                        category: Category::Mcp,
                        layer: file.layer,
                        file: Some(file.rel_path.clone()),
                        range: Some(srv.range),
                        related_locations: Vec::new(),
                        matched_bytes: cmd.len() as u64,
                        est_save_bytes: 0,
                        savings_scope: SavingsScope::None,
                        message: format!(
                            "MCP server '{safe_name}' command ({safe_cmd}) did not resolve to an executable file on host PATH/PATHEXT (directories and shell aliases excluded)."
                        ),
                        suggestion:
                            "Point 'command' to an installed executable file or absolute binary path."
                                .to_string(),
                        suppressed: false,
                        byte_span: None,
                    });
                }
            }
        }
    }

    if active_count > cfg.budgets.max_active_mcp_servers {
        findings.push(Finding {
            rule_id: "R04".to_string(),
            fingerprint: make_fingerprint("R04", Layer::Effective, None, "active_server_cap", 0),
            severity: Severity::Warn,
            category: Category::Mcp,
            layer: Layer::Effective,
            file: None,
            range: None,
            related_locations: active_locations.clone(),
            matched_bytes: active_count,
            est_save_bytes: 0,
            savings_scope: SavingsScope::None,
            message: format!(
                "{active_count} active MCP servers configured, exceeding policy-default cap ({}).",
                cfg.budgets.max_active_mcp_servers
            ),
            suggestion:
                "Disable unused MCP servers rather than blindly trimming tool descriptions."
                    .to_string(),
            suppressed: false,
            byte_span: None,
        });
    }

    if eager_max_total > cfg.budgets.max_mcp_est_tokens {
        findings.push(Finding {
            rule_id: "R04".to_string(),
            fingerprint: make_fingerprint(
                "R04",
                Layer::Effective,
                None,
                "non_deferred_token_tax",
                0,
            ),
            severity: Severity::Warn,
            category: Category::Mcp,
            layer: Layer::Effective,
            file: None,
            range: None,
            related_locations: active_locations,
            matched_bytes: eager_max_total,
            est_save_bytes: 0,
            savings_scope: SavingsScope::None,
            message: format!(
                "Non-deferred MCP worst-case catalog estimate (~{eager_max_total} tokens, {MCP_CATALOG_STAMP}) exceeds budget ({} tokens).",
                cfg.budgets.max_mcp_est_tokens
            ),
            suggestion:
                "Enable deferred/lazy MCP loading or disable rarely used eager servers."
                    .to_string(),
            suppressed: false,
            byte_span: None,
        });
    }

    if browser_servers.len() >= 2 {
        let first = &browser_servers[0];
        let others: Vec<RelatedLocation> = browser_servers
            .iter()
            .skip(1)
            .map(|(n, f, r)| RelatedLocation {
                file: f.clone(),
                range: Some(*r),
                message: format!("Additional browser MCP server '{n}'"),
            })
            .collect();
        findings.push(Finding {
            rule_id: "R04".to_string(),
            fingerprint: make_fingerprint(
                "R04",
                Layer::Effective,
                Some(&first.1),
                "dup_browser_mcp",
                0,
            ),
            severity: Severity::Info,
            category: Category::Mcp,
            layer: Layer::Effective,
            file: Some(first.1.clone()),
            range: Some(first.2),
            related_locations: others,
            matched_bytes: 0,
            est_save_bytes: 0,
            savings_scope: SavingsScope::None,
            message: format!(
                "Multiple browser automation MCP servers configured ({} active); overlaps tool schemas.",
                browser_servers.len()
            ),
            suggestion: "Keep a single browser automation MCP server enabled per workspace."
                .to_string(),
            suppressed: false,
            byte_span: None,
        });
    }

    McpAnalysisResult {
        est_token_range: [min_total, max_total],
        active_count,
    }
}

fn next_file_ord(ord_by_file: &mut BTreeMap<String, usize>, rel: &str) -> usize {
    let e = ord_by_file.entry(rel.to_string()).or_insert(0);
    let cur = *e;
    *e += 1;
    cur
}

fn is_shell_or_env_command(cmd: &str) -> bool {
    let t = cmd.trim();
    t.chars().any(char::is_whitespace) || t.starts_with('~') || t.contains('$') || t.contains('%')
}

fn sanitize_server_label(name: &str) -> String {
    if name.contains("://") || name.contains('=') || name.len() > 64 {
        "<mcp-server>".to_string()
    } else {
        name.to_string()
    }
}

fn sanitize_cmd_label(cmd: &str) -> String {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return "<empty>".to_string();
    }
    if trimmed.contains("://") || trimmed.contains('=') || trimmed.chars().any(char::is_whitespace)
    {
        return "<command>".to_string();
    }
    Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty() && s.len() <= 48)
        .unwrap_or("<command>")
        .to_string()
}

struct ParsedServer {
    name: String,
    command: Option<String>,
    args: Vec<String>,
    disabled: bool,
    deferred: bool,
    range: Range,
}

fn collect_mcp_servers(
    root: &BTreeMap<String, JsonNode>,
    default_deferred: bool,
) -> Vec<ParsedServer> {
    let mut out = Vec::new();
    if let Some(servers) = root.get("mcpServers").and_then(JsonNode::as_object) {
        for (name, node) in servers {
            if let Some(srv) = parse_server_node(name, node, default_deferred) {
                out.push(srv);
            }
        }
    }
    if let Some(mcp_obj) = root.get("mcp").and_then(JsonNode::as_object) {
        if let Some(v2_servers) = mcp_obj.get("servers").and_then(JsonNode::as_object) {
            let codemode = mcp_obj
                .get("codemode")
                .and_then(JsonNode::as_bool)
                .unwrap_or(true);
            for (name, node) in v2_servers {
                if let Some(srv) = parse_server_node(name, node, codemode) {
                    out.push(srv);
                }
            }
        } else {
            for (name, node) in mcp_obj {
                if let Some(srv) = parse_server_node(name, node, default_deferred) {
                    out.push(srv);
                }
            }
        }
    }
    out
}

fn parse_server_node(name: &str, node: &JsonNode, default_deferred: bool) -> Option<ParsedServer> {
    let obj = node.as_object()?;
    let disabled = obj
        .get("disabled")
        .and_then(JsonNode::as_bool)
        .unwrap_or(false)
        || obj
            .get("enabled")
            .and_then(JsonNode::as_bool)
            .map(|e| !e)
            .unwrap_or(false);

    let eager = obj
        .get("eager")
        .or_else(|| obj.get("force_all_tools_eager"))
        .or_else(|| obj.get("alwaysLoad"))
        .and_then(JsonNode::as_bool)
        .unwrap_or(false);

    let mut command = None;
    let mut args = Vec::new();
    if let Some(cmd_node) = obj.get("command") {
        if let Some(s) = cmd_node.as_str() {
            command = Some(s.to_string());
        } else if let Some(arr) = cmd_node.as_array() {
            if let Some(first) = arr.first().and_then(JsonNode::as_str) {
                command = Some(first.to_string());
            }
            for item in arr.iter().skip(1) {
                if let Some(s) = item.as_str() {
                    args.push(s.to_string());
                }
            }
        }
    }
    if let Some(arr) = obj.get("args").and_then(JsonNode::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                args.push(s.to_string());
            }
        }
    }

    Some(ParsedServer {
        name: name.to_string(),
        command,
        args,
        disabled,
        deferred: if eager { false } else { default_deferred },
        range: node.range,
    })
}

fn match_catalog(
    name: &str,
    command: Option<&str>,
    args: &[String],
) -> Option<&'static CatalogEntry> {
    let mut tokens: Vec<String> = Vec::new();
    push_catalog_tokens(name, &mut tokens);
    if let Some(c) = command {
        push_catalog_tokens(c, &mut tokens);
    }
    for a in args {
        push_catalog_tokens(a, &mut tokens);
    }
    CATALOG.iter().find(|entry| {
        if entry.tokens.len() == 1 {
            tokens.iter().any(|t| t == entry.tokens[0])
        } else {
            tokens
                .windows(entry.tokens.len())
                .any(|w| w.iter().zip(entry.tokens.iter()).all(|(a, b)| a == b))
        }
    })
}

fn push_catalog_tokens(raw: &str, out: &mut Vec<String>) {
    let mut cur = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            cur.push(ch.to_ascii_lowercase());
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
}

/// Strictly checks regular-file executability (never accepts directories like `.`, B4).
fn is_executable_file_available(cmd: &str, config_file: &Path) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return false;
    }

    let p = Path::new(trimmed);
    if trimmed.contains('/') || trimmed.contains('\\') {
        let resolved = if p.is_absolute() {
            p.to_path_buf()
        } else {
            config_file.parent().unwrap_or(Path::new(".")).join(p)
        };
        return is_regular_file_with_pathext(&resolved);
    }

    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    for dir in env::split_paths(&path_var) {
        if is_regular_file_with_pathext(&dir.join(trimmed)) {
            return true;
        }
    }
    false
}

fn is_regular_file_with_pathext(candidate: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(candidate)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        if candidate.is_file() {
            return true;
        }
        #[cfg(windows)]
        {
            if candidate.extension().is_none() {
                let pathext =
                    env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
                for ext in pathext.split(';').filter(|e| !e.is_empty()) {
                    let mut s = candidate.as_os_str().to_os_string();
                    s.push(ext);
                    if std::path::PathBuf::from(s).is_file() {
                        return true;
                    }
                }
            }
        }
        false
    }
}
