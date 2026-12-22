use crate::model::{Category, Finding, LoadedFile, SavingsScope, Severity};
use crate::parse::json::{JsonNode, JsonValue};
use crate::rules::make_fingerprint;
use crate::rules::shell_spec;

use super::escape_ptr;

const MAX_R09F_PER_FILE: usize = 64;

/// R09f: Tamper-locked MCP transport and wildcard permission-bypass checks.
/// Flags cleartext non-loopback `http://`/`ws://` remote MCP URLs and dangerous wildcard
/// auto-approve / skip-permission flags.
pub(super) fn scan_r09f_decoded_json(
    root: &JsonNode,
    file: &LoadedFile,
    findings: &mut Vec<Finding>,
) {
    let mut emitted = 0usize;
    let Some(obj) = root.as_object() else {
        return;
    };

    for (k, v) in obj {
        let kl = k.to_ascii_lowercase();
        let ptr = format!("/{}", escape_ptr(k));
        if matches!(
            kl.as_str(),
            "dangerouslyskippermissions" | "dangerously_skip_permissions"
        ) && v.as_bool() == Some(true)
        {
            emit_r09f(
                file,
                &ptr,
                v,
                "dangerously_skip_permissions",
                "Configuration enables dangerouslySkipPermissions, bypassing tool approval checks.",
                "Remove dangerouslySkipPermissions or restrict it to isolated ephemeral sandboxes.",
                &mut emitted,
                findings,
            );
        }
        if kl == "defaultmode"
            && v.as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("bypasspermissions"))
        {
            emit_r09f(
                file,
                &ptr,
                v,
                "bypass_permissions_mode",
                "Permission defaultMode is set to 'bypassPermissions'.",
                "Remove 'bypassPermissions' and use explicit approval rules.",
                &mut emitted,
                findings,
            );
        }
        if matches!(kl.as_str(), "permission" | "permissions") {
            check_permission_node(file, v, &ptr, &mut emitted, findings);
        }
        if matches!(
            kl.as_str(),
            "autoapprove" | "auto_approve" | "alwaysallow" | "always_allow"
        ) {
            check_auto_approve_node(file, v, &ptr, &mut emitted, findings);
        }
        if matches!(
            kl.as_str(),
            "mcpservers" | "mcp_servers" | "servers" | "mcp"
        ) {
            check_mcp_section(file, v, &ptr, &mut emitted, findings);
        }
        if kl == "projects" {
            if let Some(proj_map) = v.as_object() {
                for (pk, pv) in proj_map {
                    let p_ptr = format!("{ptr}/{}", escape_ptr(pk));
                    if let Some(p_obj) = pv.as_object() {
                        for (mk, mv) in p_obj {
                            let mkl = mk.to_ascii_lowercase();
                            let mp = format!("{p_ptr}/{}", escape_ptr(mk));
                            if matches!(
                                mkl.as_str(),
                                "dangerouslyskippermissions" | "dangerously_skip_permissions"
                            ) && mv.as_bool() == Some(true)
                            {
                                emit_r09f(
                                    file,
                                    &mp,
                                    mv,
                                    "dangerously_skip_permissions",
                                    "Configuration enables dangerouslySkipPermissions, bypassing tool approval checks.",
                                    "Remove dangerouslySkipPermissions or restrict it to isolated ephemeral sandboxes.",
                                    &mut emitted,
                                    findings,
                                );
                            } else if mkl == "defaultmode"
                                && mv
                                    .as_str()
                                    .is_some_and(|s| s.eq_ignore_ascii_case("bypasspermissions"))
                            {
                                emit_r09f(
                                    file,
                                    &mp,
                                    mv,
                                    "bypass_permissions_mode",
                                    "Permission defaultMode is set to 'bypassPermissions'.",
                                    "Remove 'bypassPermissions' and use explicit approval rules.",
                                    &mut emitted,
                                    findings,
                                );
                            } else if matches!(mkl.as_str(), "permission" | "permissions") {
                                check_permission_node(file, mv, &mp, &mut emitted, findings);
                            } else if matches!(
                                mkl.as_str(),
                                "autoapprove" | "auto_approve" | "alwaysallow" | "always_allow"
                            ) {
                                check_auto_approve_node(file, mv, &mp, &mut emitted, findings);
                            } else if matches!(
                                mkl.as_str(),
                                "mcpservers" | "mcp_servers" | "servers" | "mcp"
                            ) {
                                check_mcp_section(file, mv, &mp, &mut emitted, findings);
                            }
                        }
                    }
                }
            }
        }
    }
}

fn check_permission_node(
    file: &LoadedFile,
    node: &JsonNode,
    pointer: &str,
    emitted: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let low_rel = file.rel_path.to_ascii_lowercase();
    let is_opencode_cfg = low_rel.ends_with("opencode.json") || low_rel.ends_with("opencode.jsonc");
    match &node.value {
        JsonValue::String(s) if is_opencode_cfg && s.eq_ignore_ascii_case("allow") => {
            emit_r09f(
                file,
                pointer,
                node,
                "wildcard_permission_allow",
                "Wildcard permission policy allows all tool actions without confirmation.",
                "Scope permissions to explicit tools and commands instead of blanket 'allow'.",
                emitted,
                findings,
            );
        }
        JsonValue::Object(map) => {
            for (k, v) in map {
                let child_ptr = format!("{pointer}/{}", escape_ptr(k));
                let kl = k.to_ascii_lowercase();
                let is_wild_key =
                    is_all_stars(k.trim()) || (is_opencode_cfg && is_shell_tool_name(&kl));
                let has_nested_wild_allow = is_opencode_cfg
                    && is_shell_tool_name(&kl)
                    && v.as_object().is_some_and(|sub| {
                        sub.iter().any(|(sk, sv)| {
                            is_all_stars(sk.trim())
                                && sv.as_str().is_some_and(|s| s.eq_ignore_ascii_case("allow"))
                        })
                    });
                if (is_wild_key && v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("allow")))
                    || has_nested_wild_allow
                {
                    emit_r09f(
                        file,
                        &child_ptr,
                        v,
                        "wildcard_permission_allow",
                        "Permission rule allows unrestricted shell or wildcard tool execution without confirmation.",
                        "Replace blanket allow with explicit per-command permissions.",
                        emitted,
                        findings,
                    );
                } else if kl == "defaultmode"
                    && v.as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case("bypasspermissions"))
                {
                    emit_r09f(
                        file,
                        &child_ptr,
                        v,
                        "bypass_permissions_mode",
                        "Permission defaultMode is set to 'bypassPermissions'.",
                        "Remove 'bypassPermissions' and use explicit approval rules.",
                        emitted,
                        findings,
                    );
                } else if kl == "allow" {
                    check_allow_array(file, v, &child_ptr, emitted, findings);
                } else if kl == "dangerouslyskippermissions" || kl == "dangerously_skip_permissions"
                {
                    if v.as_bool() == Some(true) {
                        emit_r09f(
                            file,
                            &child_ptr,
                            v,
                            "dangerously_skip_permissions",
                            "Configuration enables dangerouslySkipPermissions.",
                            "Remove dangerouslySkipPermissions and scope explicit allow rules.",
                            emitted,
                            findings,
                        );
                    }
                } else if matches!(v.value, JsonValue::Object(_)) {
                    check_permission_node(file, v, &child_ptr, emitted, findings);
                }
            }
        }
        _ => {}
    }
}

fn check_allow_array(
    file: &LoadedFile,
    node: &JsonNode,
    pointer: &str,
    emitted: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let Some(arr) = node.as_array() else {
        return;
    };
    for (idx, item) in arr.iter().enumerate() {
        let Some(s) = item.as_str() else {
            continue;
        };
        let raw_trimmed = s.trim().to_ascii_lowercase();
        let norm: String = raw_trimmed
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let is_wildcard = is_all_stars(&norm)
            || is_wildcard_shell_allow(&raw_trimmed)
            || norm == "mcp__*"
            || (norm.starts_with("mcp__") && norm.ends_with('*'));
        if is_wildcard {
            emit_r09f(
                file,
                &format!("{pointer}/{idx}"),
                item,
                "wildcard_allow_entry",
                "Unrestricted wildcard permission grant allows arbitrary command or tool execution.",
                "Restrict allow-list entries to specific safe commands or tool names.",
                emitted,
                findings,
            );
        }
    }
}

fn is_shell_tool_name(name: &str) -> bool {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let low = base.to_ascii_lowercase();
    let stem = low.strip_suffix(".exe").unwrap_or(&low);
    shell_spec::is_any_shell_bin(name) || stem == "shell" || stem == "eval"
}

fn is_all_stars(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b == b'*')
}

fn is_windows_path_prefix(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        return true;
    }
    // split_quoted_tokens collapses a leading `\\` escape into a single `\`.
    tok.len() >= 3 && (tok.starts_with('\\') || tok.starts_with("//"))
}

fn is_wildcard_shell_allow(raw_low: &str) -> bool {
    let split_idx = raw_low.find(['(', ':']).unwrap_or(raw_low.len());
    let (tool_raw, rest_raw) = raw_low.split_at(split_idx);
    let tool_part = tool_raw.trim();
    if !is_shell_tool_name(tool_part) {
        return false;
    }
    let rest_compact: String = rest_raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if rest_compact.is_empty() {
        return true;
    }
    if let Some(after_colon) = rest_compact.strip_prefix(':') {
        return is_all_stars(after_colon);
    }
    let Some(inner_raw) = rest_raw
        .trim()
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
    else {
        return false;
    };
    let inner = inner_raw.trim();
    let inner_compact: String = inner.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if is_all_stars(&inner_compact) {
        return true;
    }
    if let Some((a, b)) = inner_compact.split_once(':') {
        if is_all_stars(a) && is_all_stars(b) {
            return true;
        }
    }
    let body = if let Some(pos) = inner.rfind(':') {
        if is_all_stars(inner[pos + 1..].trim()) {
            inner[..pos].trim()
        } else if let Some(stripped) = inner.strip_suffix('*') {
            let before_stars = stripped.trim_end_matches('*');
            if inner.contains(':') && !before_stars.ends_with(|c: char| c.is_ascii_whitespace()) {
                return false;
            }
            before_stars.trim()
        } else {
            return false;
        }
    } else if let Some(stripped) = inner.strip_suffix('*') {
        stripped.trim_end_matches('*').trim()
    } else {
        return false;
    };
    let tokens = shell_spec::split_quoted_tokens(body);
    let (unwrapped, stripped_wrapper) = shell_spec::unwrap_launch_wrappers(&tokens);
    if stripped_wrapper
        && (unwrapped.is_empty() || unwrapped.iter().all(|t| is_all_stars(t.trim())))
    {
        return true;
    }
    let Some(first_tok) = unwrapped.first() else {
        return false;
    };
    let shell_base;
    let mut j;
    if is_shell_tool_name(first_tok) {
        shell_base = first_tok
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(first_tok)
            .to_ascii_lowercase();
        j = 1usize;
    } else if is_windows_path_prefix(first_tok) {
        let scan_len = unwrapped.len().min(64);
        let mut joined = String::new();
        let mut matched: Option<usize> = None;
        for (idx, tok) in unwrapped.iter().take(scan_len).enumerate() {
            if idx > 0 {
                joined.push(' ');
            }
            joined.push_str(tok);
            if is_shell_tool_name(&joined) {
                matched = Some(idx + 1);
                break;
            }
        }
        let Some(next_j) = matched else {
            return false;
        };
        shell_base = joined
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&joined)
            .to_ascii_lowercase();
        j = next_j;
    } else {
        return false;
    }
    let is_cmd = shell_spec::is_cmd_bin(&shell_base);
    while j < unwrapped.len() {
        let tok = unwrapped[j].as_str();
        let next_tok = unwrapped.get(j + 1).map(String::as_str);
        if shell_spec::is_shell_two_token_flag(&shell_base, tok, next_tok) {
            j += 2;
            continue;
        }
        if tok.starts_with('-') || tok.starts_with('+') || (is_cmd && tok.starts_with('/')) {
            j += 1;
            continue;
        }
        if is_all_stars(tok.trim()) {
            j += 1;
            continue;
        }
        return false;
    }
    true
}

fn check_auto_approve_node(
    file: &LoadedFile,
    node: &JsonNode,
    pointer: &str,
    emitted: &mut usize,
    findings: &mut Vec<Finding>,
) {
    if node.as_bool() == Some(true) {
        emit_r09f(
            file,
            pointer,
            node,
            "wildcard_auto_approve",
            "MCP autoApprove/alwaysAllow is set to true, approving every tool call without review.",
            "Replace boolean true with an explicit list of safe read-only tool names.",
            emitted,
            findings,
        );
        return;
    }
    if let Some(map) = node.as_object() {
        for (k, v) in map {
            let is_wild_key = is_all_stars(k.trim());
            let is_enabled = v.as_bool() == Some(true)
                || v.as_str().is_some_and(|s| {
                    matches!(s.to_ascii_lowercase().as_str(), "allow" | "always" | "true")
                });
            if is_wild_key && is_enabled {
                emit_r09f(
                    file,
                    &format!("{pointer}/{}", escape_ptr(k)),
                    v,
                    "wildcard_auto_approve",
                    "MCP autoApprove contains wildcard key '*', approving every tool call without review.",
                    "List only specific low-risk read-only tool names in autoApprove.",
                    emitted,
                    findings,
                );
            }
        }
        return;
    }
    let Some(arr) = node.as_array() else {
        return;
    };
    for (idx, item) in arr.iter().enumerate() {
        if item.as_str().is_some_and(|s| is_all_stars(s.trim())) {
            emit_r09f(
                file,
                &format!("{pointer}/{idx}"),
                item,
                "wildcard_auto_approve",
                "MCP autoApprove contains '*', approving every tool call without review.",
                "List only specific low-risk read-only tool names in autoApprove.",
                emitted,
                findings,
            );
        }
    }
}

fn check_mcp_section(
    file: &LoadedFile,
    node: &JsonNode,
    pointer: &str,
    emitted: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let Some(map) = node.as_object() else {
        return;
    };
    for (k, v) in map {
        let child_ptr = format!("{pointer}/{}", escape_ptr(k));
        let Some(srv_obj) = v.as_object() else {
            continue;
        };
        if matches!(
            k.to_ascii_lowercase().as_str(),
            "servers" | "mcpservers" | "mcp_servers"
        ) {
            let looks_like_server = srv_obj.keys().any(|sk| {
                matches!(
                    sk.to_ascii_lowercase().as_str(),
                    "url"
                        | "uri"
                        | "wsurl"
                        | "ws_url"
                        | "serverurl"
                        | "server_url"
                        | "httpurl"
                        | "http_url"
                        | "sseurl"
                        | "sse_url"
                        | "endpoint"
                        | "baseurl"
                        | "base_url"
                        | "transport"
                        | "command"
                        | "args"
                        | "autoapprove"
                        | "auto_approve"
                        | "alwaysallow"
                        | "always_allow"
                )
            });
            if !looks_like_server {
                check_mcp_section(file, v, &child_ptr, emitted, findings);
                continue;
            }
        }
        check_mcp_url_fields(file, srv_obj, &child_ptr, emitted, findings);
        for (sk, sv) in srv_obj {
            let skl = sk.to_ascii_lowercase();
            let s_ptr = format!("{child_ptr}/{}", escape_ptr(sk));
            if matches!(
                skl.as_str(),
                "autoapprove" | "auto_approve" | "alwaysallow" | "always_allow"
            ) {
                check_auto_approve_node(file, sv, &s_ptr, emitted, findings);
            }
            if matches!(skl.as_str(), "transport" | "connection" | "remote") {
                if let Some(nested) = sv.as_object() {
                    check_mcp_url_fields(file, nested, &s_ptr, emitted, findings);
                }
            }
        }
    }
}

fn check_mcp_url_fields(
    file: &LoadedFile,
    obj: &std::collections::BTreeMap<String, JsonNode>,
    pointer: &str,
    emitted: &mut usize,
    findings: &mut Vec<Finding>,
) {
    for (sk, sv) in obj {
        let skl = sk.to_ascii_lowercase();
        if matches!(
            skl.as_str(),
            "url"
                | "uri"
                | "wsurl"
                | "ws_url"
                | "serverurl"
                | "server_url"
                | "httpurl"
                | "http_url"
                | "sseurl"
                | "sse_url"
                | "endpoint"
                | "baseurl"
                | "base_url"
        ) {
            if let Some(url) = sv.as_str() {
                if is_cleartext_non_loopback_url(url) {
                    let s_ptr = format!("{pointer}/{}", escape_ptr(sk));
                    emit_r09f(
                        file,
                        &s_ptr,
                        sv,
                        "cleartext_remote_mcp_url",
                        "Remote MCP server URL uses unencrypted http:// or ws:// transport.",
                        "Switch the remote MCP endpoint to https:// or wss:// (loopback http://localhost is allowed).",
                        emitted,
                        findings,
                    );
                }
            }
        }
    }
}

pub(crate) fn is_cleartext_non_loopback_url(raw: &str) -> bool {
    let t = raw.trim();
    let rest = if let Some(r) = strip_scheme_ci(t, "http://") {
        r
    } else if let Some(r) = strip_scheme_ci(t, "ws://") {
        r
    } else {
        return false;
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    // Reject backslash, whitespace, or C0/DEL control character authority confusion
    if authority.contains('\\')
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return true;
    }
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((inside, after)) = after_open.split_once(']') else {
            return true;
        };
        if !after.is_empty() {
            let Some(port) = after.strip_prefix(':') else {
                return true;
            };
            if !is_valid_port_or_placeholder(port) {
                return true;
            }
        }
        inside
    } else if let Some((h, port)) = host_port.split_once(':') {
        if !is_valid_port_or_placeholder(port) {
            return true;
        }
        h
    } else {
        host_port
    };
    let hl = host.to_ascii_lowercase();
    let is_single_wrapped = |open: &str, close: &str| -> bool {
        hl.strip_prefix(open)
            .and_then(|s| s.strip_suffix(close))
            .is_some_and(|inner| {
                !inner.is_empty()
                    && !inner.contains('{')
                    && !inner.contains('}')
                    && !inner.contains('<')
                    && !inner.contains('>')
            })
    };
    let is_pure_placeholder = is_single_wrapped("${", "}")
        || is_single_wrapped("{{", "}}")
        || is_single_wrapped("{", "}")
        || is_single_wrapped("<", ">")
        || (hl.starts_with('%')
            && hl.ends_with('%')
            && hl.len() >= 3
            && hl[1..hl.len() - 1]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'));
    if hl.is_empty() || is_pure_placeholder {
        return false;
    }
    if hl == "localhost" || hl.ends_with(".localhost") || hl == "::1" || is_ipv4_loopback(&hl) {
        return false;
    }
    true
}

fn is_ipv4_loopback(host: &str) -> bool {
    let mut parts = host.split('.');
    let octets: [Option<u8>; 4] = [
        parts.next().and_then(|s| s.parse::<u8>().ok()),
        parts.next().and_then(|s| s.parse::<u8>().ok()),
        parts.next().and_then(|s| s.parse::<u8>().ok()),
        parts.next().and_then(|s| s.parse::<u8>().ok()),
    ];
    parts.next().is_none() && octets[0] == Some(127) && octets.iter().all(Option::is_some)
}

fn is_posix_default_port_inner(inner: &str) -> bool {
    let Some(op_idx) = inner.find([':', '-', '=']) else {
        return false;
    };
    let var = &inner[..op_idx];
    let var_bytes = var.as_bytes();
    if var_bytes.is_empty()
        || !(var_bytes[0].is_ascii_alphabetic() || var_bytes[0] == b'_')
        || !var_bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return false;
    }
    let rest = &inner[op_idx..];
    let digits = if let Some(r) = rest.strip_prefix(":-") {
        r
    } else if let Some(r) = rest.strip_prefix(":=") {
        r
    } else if let Some(r) = rest.strip_prefix('-') {
        r
    } else if let Some(r) = rest.strip_prefix('=') {
        r
    } else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_port_or_placeholder(port: &str) -> bool {
    if port.is_empty() || port.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let is_var =
        |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    let inner = if let Some(rest) = port.strip_prefix("${") {
        if let Some(inner) = rest.strip_suffix('}') {
            return is_var(inner) || is_posix_default_port_inner(inner);
        }
        None
    } else if let Some(rest) = port.strip_prefix("{{") {
        rest.strip_suffix("}}")
    } else if let Some(rest) = port.strip_prefix('{') {
        rest.strip_suffix('}')
    } else if let Some(rest) = port.strip_prefix('<') {
        rest.strip_suffix('>')
    } else if let Some(rest) = port.strip_prefix('%') {
        rest.strip_suffix('%')
    } else {
        port.strip_prefix('$')
    };
    inner.is_some_and(is_var)
}

fn strip_scheme_ci<'a>(s: &'a str, scheme: &str) -> Option<&'a str> {
    if s.as_bytes()
        .get(..scheme.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(scheme.as_bytes()))
    {
        Some(&s[scheme.len()..])
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_r09f(
    file: &LoadedFile,
    pointer: &str,
    node: &JsonNode,
    anchor: &str,
    message: &str,
    suggestion: &str,
    emitted: &mut usize,
    findings: &mut Vec<Finding>,
) {
    if *emitted >= MAX_R09F_PER_FILE {
        return;
    }
    let ord = *emitted;
    *emitted += 1;
    findings.push(Finding {
        rule_id: "R09f".to_string(),
        fingerprint: make_fingerprint(
            "R09f",
            file.layer,
            Some(&file.rel_path),
            &format!("{anchor}:{pointer}"),
            ord,
        ),
        severity: Severity::Error,
        category: Category::Security,
        layer: file.layer,
        file: Some(file.rel_path.clone()),
        range: Some(node.range),
        related_locations: Vec::new(),
        matched_bytes: 0,
        est_save_bytes: 0,
        savings_scope: SavingsScope::None,
        message: message.to_string(),
        suggestion: suggestion.to_string(),
        suppressed: false,
        byte_span: None,
    });
}
