use std::collections::BTreeMap;
use std::env;
use std::path::Path;

use crate::config::AcgConfig;
use crate::model::{
    ArtifactKind, Category, ContextIr, Finding, Layer, LoadedFile, Range, RelatedLocation,
    SavingsScope, Severity,
};
use crate::parse::json::{parse_json, JsonNode};
use crate::rules::make_fingerprint;
use crate::rules::shell_spec;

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
    run_r04_inner(ir, cfg, no_path_probe, strict_path, true, findings)
}

pub(crate) fn analyze_mcp_budget_only(ir: &ContextIr, cfg: &AcgConfig) -> McpAnalysisResult {
    let mut ignored = Vec::new();
    run_r04_inner(ir, cfg, true, false, false, &mut ignored)
}

fn run_r04_inner(
    ir: &ContextIr,
    cfg: &AcgConfig,
    no_path_probe: bool,
    strict_path: bool,
    emit_findings: bool,
    findings: &mut Vec<Finding>,
) -> McpAnalysisResult {
    // Resolve effective server definitions with cross-layer shadowing (User -> Project override by name).
    let mut effective_servers: BTreeMap<String, (&LoadedFile, ParsedServer)> = BTreeMap::new();
    for file in &ir.other_files {
        if file.kind != ArtifactKind::McpConfig {
            continue;
        }
        let mode = crate::adapter::json_mode_for_path(&file.rel_path);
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

        if !emit_findings {
            continue;
        }
        let r04a_enabled = !cfg
            .disabled_rules
            .iter()
            .any(|r| r.eq_ignore_ascii_case("R04a") || r.eq_ignore_ascii_case("R04"));
        if r04a_enabled {
            emit_unpinned_mcp_package_finding(file, srv, &safe_name, &mut ord_by_file, findings);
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
                    let anchor = format!("catalog_hint:{safe_name}");
                    let ord = next_anchor_ord(&mut ord_by_file, &file.rel_path, &anchor);
                    findings.push(Finding {
                        rule_id: "R04".to_string(),
                        fingerprint: make_fingerprint(
                            "R04",
                            file.layer,
                            Some(&file.rel_path),
                            &anchor,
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
                    let anchor = format!("path_missing:{safe_name}");
                    let ord = next_anchor_ord(&mut ord_by_file, &file.rel_path, &anchor);
                    let safe_cmd = sanitize_cmd_label(cmd);
                    findings.push(Finding {
                        rule_id: "R04".to_string(),
                        fingerprint: make_fingerprint(
                            "R04",
                            file.layer,
                            Some(&file.rel_path),
                            &anchor,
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

    if !emit_findings {
        return McpAnalysisResult {
            est_token_range: [min_total, max_total],
            active_count,
        };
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

fn next_anchor_ord(ord_by_key: &mut BTreeMap<String, usize>, rel: &str, anchor: &str) -> usize {
    let key = format!("{rel}\0{anchor}");
    let e = ord_by_key.entry(key).or_insert(0);
    let cur = *e;
    *e += 1;
    cur
}

fn emit_unpinned_mcp_package_finding(
    file: &LoadedFile,
    srv: &ParsedServer,
    safe_name: &str,
    ord_by_file: &mut BTreeMap<String, usize>,
    findings: &mut Vec<Finding>,
) {
    let Some(ref cmd) = srv.command else {
        return;
    };
    let bin = Path::new(cmd)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(cmd)
        .to_ascii_lowercase();
    let is_direct_runner = matches!(
        bin.as_str(),
        "npx" | "npx.cmd" | "npx.exe" | "npx.ps1" | "uvx" | "uvx.cmd" | "uvx.exe" | "uvx.ps1"
    );
    let (eff_bin, eff_args): (String, Vec<String>) = if is_direct_runner {
        (bin.clone(), srv.args.clone())
    } else if let Some((rb, ra)) = extract_wrapped_runner(&bin, &srv.args) {
        (rb, ra)
    } else {
        return;
    };
    let Some(pkg) = select_risky_package_arg(&eff_args, eff_bin.starts_with("uvx")) else {
        return;
    };
    if is_local_or_pinned_package(pkg) {
        return;
    }
    let is_floating_tag = is_floating_latest_tag(pkg);
    let severity = if is_floating_tag {
        Severity::Warn
    } else {
        Severity::Info
    };
    let safe_pkg = if pkg.contains("://") || pkg.contains('=') || pkg.len() > 80 {
        "<package>"
    } else {
        pkg
    };
    let anchor = format!("unpinned_pkg:{safe_name}");
    let ord = next_anchor_ord(ord_by_file, &file.rel_path, &anchor);
    let message = if is_floating_tag {
        format!(
            "MCP server '{safe_name}' runs floating package tag '{safe_pkg}' via {eff_bin}, allowing unreviewed supply-chain updates."
        )
    } else {
        format!("MCP server '{safe_name}' runs unpinned package '{safe_pkg}' via {eff_bin}.")
    };
    findings.push(Finding {
        rule_id: "R04a".to_string(),
        fingerprint: make_fingerprint("R04a", file.layer, Some(&file.rel_path), &anchor, ord),
        severity,
        category: Category::Mcp,
        layer: file.layer,
        file: Some(file.rel_path.clone()),
        range: Some(srv.range),
        related_locations: Vec::new(),
        matched_bytes: pkg.len() as u64,
        est_save_bytes: 0,
        savings_scope: SavingsScope::None,
        message,
        suggestion:
            "Pin the MCP package to an exact immutable version (e.g. pkg@1.2.3 or pkg==1.2.3)."
                .to_string(),
        suppressed: false,
        byte_span: None,
    });
}

fn unwrap_runner_prefixes(tokens: Vec<String>) -> Vec<String> {
    let mut current = tokens;
    for _ in 0..shell_spec::MAX_WRAPPER_STEPS {
        if current.is_empty() {
            return current;
        }
        let mut start = 0usize;
        while start < current.len() {
            let t = current[start].trim_matches(['"', '\'']);
            if t == "&" || t.eq_ignore_ascii_case("exec") {
                start += 1;
            } else {
                break;
            }
        }
        if start >= current.len() {
            return Vec::new();
        }
        let (next, stripped) = shell_spec::unwrap_launch_wrappers(&current[start..]);
        if !stripped {
            return next.into_owned();
        }
        current = next.into_owned();
    }
    current
}

fn extract_wrapped_runner(bin: &str, args: &[String]) -> Option<(String, Vec<String>)> {
    let mut cur_bin = bin.to_string();
    let mut cur_args = args.to_vec();
    for _ in 0..4 {
        let flat: Vec<String> = if shell_spec::is_any_shell_bin(&cur_bin) {
            let is_ps = shell_spec::is_powershell_bin(&cur_bin);
            let is_cmd = shell_spec::is_cmd_bin(&cur_bin);
            if is_cmd {
                if let Some((idx, payload)) = cur_args.iter().enumerate().find_map(|(idx, a)| {
                    shell_spec::extract_attached_cmd_payload(a).map(|p| (idx, p))
                }) {
                    let mut out: Vec<String> = shell_spec::split_quoted_tokens(payload);
                    if idx + 1 < cur_args.len() {
                        out.extend(cur_args[idx + 1..].iter().cloned());
                    }
                    unwrap_runner_prefixes(out)
                } else {
                    let idx = cur_args
                        .iter()
                        .position(|a| shell_spec::is_shell_cmd_flag(a, is_ps))?;
                    let payload = cur_args.get(idx + 1)?;
                    let mut out: Vec<String> = shell_spec::split_quoted_tokens(payload);
                    if idx + 2 < cur_args.len() {
                        out.extend(cur_args[idx + 2..].iter().cloned());
                    }
                    unwrap_runner_prefixes(out)
                }
            } else {
                let idx = cur_args
                    .iter()
                    .position(|a| shell_spec::is_shell_cmd_flag(a, is_ps))?;
                let payload = cur_args.get(idx + 1)?;
                let mut out: Vec<String> = shell_spec::split_quoted_tokens(payload);
                if idx + 2 < cur_args.len() {
                    out.extend(cur_args[idx + 2..].iter().cloned());
                }
                unwrap_runner_prefixes(out)
            }
        } else {
            let mut full = Vec::with_capacity(cur_args.len() + 1);
            full.push(cur_bin.clone());
            full.extend(cur_args.iter().cloned());
            let (next, stripped) = shell_spec::unwrap_launch_wrappers(&full);
            if !stripped {
                return None;
            }
            unwrap_runner_prefixes(next.into_owned())
        };
        let first = flat.first()?.trim_matches(['"', '\'']);
        let b = Path::new(first)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(first)
            .to_ascii_lowercase();
        if matches!(
            b.as_str(),
            "npx" | "npx.cmd" | "npx.exe" | "npx.ps1" | "uvx" | "uvx.cmd" | "uvx.exe" | "uvx.ps1"
        ) {
            return Some((b, flat[1..].to_vec()));
        }
        cur_bin = b;
        cur_args = flat[1..].to_vec();
    }
    None
}

fn select_risky_package_arg(args: &[String], is_uvx: bool) -> Option<&str> {
    let mut i = 0usize;
    let mut primary_pkgs: Vec<&str> = Vec::new();
    let mut extra_pkgs: Vec<&str> = Vec::new();
    let mut positional: Option<&str> = None;
    while i < args.len() {
        let t = args[i].trim();
        if t.is_empty() || t == "--" {
            i += 1;
            continue;
        }
        if is_uvx {
            if t == "-p" || t == "--with-editable" {
                i += 2;
                continue;
            }
            if t.starts_with("-p=")
                || t.starts_with("--with-editable=")
                || (t.starts_with("-p") && t.len() > 2 && !t.starts_with("-package"))
            {
                i += 1;
                continue;
            }
        }
        if let Some(pkg) = t
            .strip_prefix("--package=")
            .or_else(|| t.strip_prefix("--from="))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            primary_pkgs.push(pkg);
            i += 1;
            continue;
        }
        if let Some(pkg) = t
            .strip_prefix("--with=")
            .or_else(|| t.strip_prefix("-w="))
            .or_else(|| {
                t.strip_prefix("-w")
                    .filter(|s| !s.is_empty() && !s.starts_with('-'))
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            extra_pkgs.push(pkg);
            i += 1;
            continue;
        }
        if let Some(pkg) = (!is_uvx)
            .then(|| t.strip_prefix("-p="))
            .flatten()
            .or_else(|| {
                (!is_uvx)
                    .then(|| t.strip_prefix("-p"))
                    .flatten()
                    .filter(|s| {
                        !s.is_empty() && !s.starts_with('-') && !is_known_npm_single_dash_p_flag(t)
                    })
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            primary_pkgs.push(pkg);
            i += 1;
            continue;
        }
        if matches!(
            t,
            "--python"
                | "--index-url"
                | "--extra-index-url"
                | "--registry"
                | "--cache"
                | "--prefix"
                | "--userconfig"
                | "--cache-dir"
                | "--directory"
                | "-C"
                | "--with-requirements"
                | "--project"
                | "--constraints"
                | "--find-links"
                | "-prefix"
        ) {
            i += 2;
            continue;
        }
        if is_known_npm_single_dash_p_flag(t) {
            i += 1;
            continue;
        }
        if matches!(t, "--package" | "--from") || (!is_uvx && t == "-p") {
            if let Some(pkg) = args.get(i + 1).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                primary_pkgs.push(pkg);
            }
            i += 2;
            continue;
        }
        if matches!(t, "--with" | "-w") {
            if let Some(pkg) = args.get(i + 1).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                extra_pkgs.push(pkg);
            }
            i += 2;
            continue;
        }
        if t == "-c" {
            if let Some(cmd_str) = args.get(i + 1).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                primary_pkgs.push(cmd_str);
            }
            i += 2;
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        if positional.is_none() {
            positional = Some(t);
        }
        i += 1;
    }
    if let Some(unpinned) = primary_pkgs
        .iter()
        .copied()
        .find(|p| !is_local_or_pinned_package(p))
    {
        return Some(unpinned);
    }
    if let Some(unpinned) = extra_pkgs
        .iter()
        .copied()
        .find(|p| !is_local_or_pinned_package(p))
    {
        return Some(unpinned);
    }
    if primary_pkgs.is_empty() {
        if let Some(p) = positional {
            if !is_local_or_pinned_package(p) {
                return Some(p);
            }
        }
    }
    None
}

fn is_known_npm_single_dash_p_flag(flag: &str) -> bool {
    matches!(
        flag.to_ascii_lowercase().as_str(),
        "-prefer-offline"
            | "-prefer-online"
            | "-production"
            | "-parseable"
            | "-prefix"
            | "-progress"
            | "-proxy"
            | "-package"
    )
}

fn is_floating_latest_tag(pkg: &str) -> bool {
    let low = pkg.to_ascii_lowercase();
    if low.ends_with("@latest")
        || low.ends_with(":latest")
        || low.ends_with("==latest")
        || low.ends_with("@next")
        || low.ends_with("@canary")
        || low.ends_with("@beta")
        || low.ends_with("@alpha")
        || low.ends_with("@rc")
        || low.ends_with("@dev")
        || low.ends_with("@nightly")
        || low.ends_with("#main")
        || low.ends_with("#master")
        || low.ends_with("#head")
        || low.ends_with("#latest")
        || low.ends_with("#next")
        || low.ends_with("#canary")
    {
        return true;
    }
    if let Some((_, rhs)) = low.split_once("==") {
        if !low.contains("://") && rhs.contains('*') {
            return true;
        }
    }
    if low.ends_with("@*") || low.ends_with("==*") {
        return true;
    }
    let after_scope = low.strip_prefix('@').unwrap_or(&low);
    if let Some((_, ver)) = after_scope.rsplit_once('@') {
        if ver.starts_with('^')
            || ver.starts_with('~')
            || ver.starts_with(">=")
            || ver.starts_with("<=")
            || ver.starts_with('>')
            || ver.starts_with('<')
        {
            return true;
        }
        let v = ver.strip_prefix('v').unwrap_or(ver);
        if !v.is_empty()
            && !v.contains('.')
            && v.bytes().all(|b| b.is_ascii_digit())
            && v.len() <= 4
        {
            return true;
        }
    }
    false
}

fn is_local_or_pinned_package(pkg: &str) -> bool {
    if pkg.starts_with("./")
        || pkg.starts_with("../")
        || pkg.starts_with('/')
        || pkg.starts_with('\\')
        || pkg.starts_with("file:")
    {
        return true;
    }
    if is_floating_latest_tag(pkg) {
        return false;
    }
    if let Some((_, rest)) = pkg.split_once("@sha256:") {
        return rest.len() == 64 && rest.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if !pkg.contains("://") {
        if let Some((_, ver)) = pkg.split_once("==") {
            let v = ver.split([';', ',', ' ']).next().unwrap_or(ver);
            return !v.is_empty()
                && !v.contains('*')
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b'_'));
        }
    }
    if let Some((_, frag)) = pkg.rsplit_once('#') {
        return (frag.len() == 40 || frag.len() == 64)
            && frag.bytes().all(|b| b.is_ascii_hexdigit());
    }
    let after_scope = pkg.strip_prefix('@').unwrap_or(pkg);
    if let Some((_, ver)) = after_scope.rsplit_once('@') {
        let v = ver.strip_prefix('v').unwrap_or(ver);
        let is_commit_sha =
            (v.len() == 40 || v.len() == 64) && v.bytes().all(|b| b.is_ascii_hexdigit());
        if is_commit_sha {
            return true;
        }
        // Reject hyphen ranges (e.g. 1.0.0-2.0.0) and floating prerelease tags (e.g. 1.0.0-latest)
        if let Some((core, suffix)) = v.split_once('-') {
            let suf_low = suffix.to_ascii_lowercase();
            let suffix_is_version_range = suffix.contains('.')
                || matches!(
                    suf_low.as_str(),
                    "latest" | "next" | "canary" | "beta" | "alpha" | "rc" | "dev" | "nightly"
                );
            if suffix_is_version_range {
                return false;
            }
            let parts: Vec<&str> = core.split('.').collect();
            return parts.len() >= 2
                && parts
                    .iter()
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        }
        let parts: Vec<&str> = v.split('.').collect();
        if parts.len() >= 2
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return true;
        }
    }
    false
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
    if let Some(servers) = root.get("servers").and_then(JsonNode::as_object) {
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
            // OpenCode V1 `mcp.<name>` does not inherit a clobbered V2 `codemode` scalar.
            for (name, node) in mcp_obj {
                if let Some(srv) = parse_server_node(name, node, false) {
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
