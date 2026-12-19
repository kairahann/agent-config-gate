use std::collections::BTreeMap;

use crate::model::{Category, Finding, Layer, LoadedFile, SavingsScope, Severity};
use crate::parse::json::JsonNode;
use crate::rules::make_fingerprint;

use super::r09b_heuristics::{
    is_cli_mode_word, is_non_secret_mode_value, is_plaintext_secret_literal, is_secret_suspect_key,
    is_url_like_key, looks_like_url_or_proto_relative, record_secret_literal, split_command_tokens,
    url_has_embedded_secret,
};

pub(super) fn scan_r09b_node(
    root: &JsonNode,
    file: &LoadedFile,
    claude_home_state_file: bool,
    findings: &mut Vec<Finding>,
    detected_literals: &mut Vec<String>,
) {
    let mut ordinal = 0usize;
    walk_r09b_node(
        root,
        "",
        file,
        false,
        claude_home_state_file,
        root,
        &mut ordinal,
        findings,
        detected_literals,
    );
}

/// Claude Code writes a few top-level metadata strings into ~/.claude.json whose
/// names contain KEY or TOKEN but which are never credentials. Exempt only those
/// exact top-level scalar string fields in that user-state file; nested values,
/// case variants, and all other credential fields must still be reported.
fn is_non_secret_claude_state_string(
    file: &LoadedFile,
    claude_home_state_file: bool,
    pointer: &str,
    key: &str,
    value: &JsonNode,
) -> bool {
    if !pointer.is_empty() || value.as_str().is_none() {
        return false;
    }
    if key != "impressionKey" && key != "claudeCodeFirstTokenDate" {
        return false;
    }
    if !claude_home_state_file || file.layer != Layer::User {
        return false;
    }
    let rel = file.rel_path.replace('\\', "/");
    if !matches!(
        rel.as_str(),
        ".claude.json"
            | "user/.claude.json"
            | "claude-user/.claude.json"
            | "user/claude-user/.claude.json"
    ) {
        return false;
    }
    // The exemption applies only when the loaded file is actually the user-root
    // ~/.claude.json (home directory as the loading base), never to a project
    // file that merely shares one of the display labels through an import path.
    file.abs_path == file.boundary_root.join(".claude.json")
}

fn is_opencode_config_file(file: &LoadedFile) -> bool {
    let base = file
        .rel_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(file.rel_path.as_str());
    base.eq_ignore_ascii_case("opencode.json") || base.eq_ignore_ascii_case("opencode.jsonc")
}

fn is_local_opencode_provider_holder(node: &JsonNode, holder: &str) -> bool {
    let Some(settings) = node
        .as_object()
        .and_then(|obj| obj.get(holder))
        .and_then(JsonNode::as_object)
    else {
        return false;
    };
    let Some(base_url) = settings.get("baseURL").and_then(JsonNode::as_str) else {
        return false;
    };
    url_host_is_loopback(base_url)
}

fn json_pointer_escape(token: &str) -> String {
    let mut out = String::with_capacity(token.len());
    for ch in token.chars() {
        match ch {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_json_pointer_segment(segment: &str) -> String {
    segment.replace("~1", "/").replace("~0", "~")
}

fn is_provider_settings_pointer(pointer: &str) -> bool {
    let segments: Vec<&str> = pointer.split('/').collect();
    segments.len() == 4
        && segments[0].is_empty()
        && matches!(segments[1], "provider" | "providers")
        && !segments[2].is_empty()
        && matches!(segments[3], "options" | "settings")
}

/// The only allowed non-credential "local" literal is OpenCode's
/// `provider(s).<id>.(options|settings).apiKey: "local"` placeholder on a
/// loopback provider. Look the provider up from the JSON root using the
/// escaped JSON Pointer so the normal walker never skips any value or key
/// context.
fn is_opencode_local_provider_placeholder(
    root: &JsonNode,
    file: &LoadedFile,
    pointer: &str,
    key: &str,
    value: &str,
) -> bool {
    if key != "apiKey" || !value.eq_ignore_ascii_case("local") {
        return false;
    }
    if !is_opencode_config_file(file) || !is_provider_settings_pointer(pointer) {
        return false;
    }
    let segments: Vec<&str> = pointer.split('/').collect();
    let provider_id = unescape_json_pointer_segment(segments[2]);
    let Some(provider) = root
        .as_object()
        .and_then(|obj| obj.get(segments[1]))
        .and_then(JsonNode::as_object)
        .and_then(|providers| providers.get(provider_id.as_str()))
    else {
        return false;
    };
    is_local_opencode_provider_holder(provider, segments[3])
}

fn parse_valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

fn url_host_is_loopback(url: &str) -> bool {
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) || url.contains('\\') {
        return false;
    }
    let Some((scheme, after_scheme)) = url.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = if let Some(rest) = authority.strip_prefix('[') {
        let Some((inside, suffix)) = rest.split_once(']') else {
            return false;
        };
        if !suffix.is_empty() {
            let Some(port) = suffix.strip_prefix(':') else {
                return false;
            };
            if !parse_valid_port(port) {
                return false;
            }
        }
        inside
    } else {
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        if let Some(port) = port {
            if !parse_valid_port(port) {
                return false;
            }
        }
        host
    };
    let host = host.to_ascii_lowercase();
    matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1")
}

#[allow(clippy::too_many_arguments)]
fn walk_r09b_node(
    node: &JsonNode,
    pointer: &str,
    file: &LoadedFile,
    in_permissions: bool,
    claude_home_state_file: bool,
    root: &JsonNode,
    ordinal: &mut usize,
    findings: &mut Vec<Finding>,
    detected_literals: &mut Vec<String>,
) {
    let Some(obj) = node.as_object() else {
        if let Some(arr) = node.as_array() {
            for (idx, item) in arr.iter().enumerate() {
                walk_r09b_node(
                    item,
                    &format!("{pointer}/{idx}"),
                    file,
                    in_permissions,
                    false,
                    root,
                    ordinal,
                    findings,
                    detected_literals,
                );
            }
        }
        return;
    };

    for (k, v) in obj {
        let child_ptr = format!("{pointer}/{}", json_pointer_escape(k));
        let k_low = k.to_ascii_lowercase();
        match k_low.as_str() {
            "env" | "environment" | "headers" => {
                let is_headers = k_low == "headers";
                let url_label = if is_headers { "headers.url" } else { "env.url" };
                if let Some(kv_map) = v.as_object() {
                    walk_r09b_kv_map(
                        kv_map,
                        &child_ptr,
                        file,
                        root,
                        None,
                        ordinal,
                        findings,
                        detected_literals,
                    );
                } else if let Some(arr) = v.as_array() {
                    for (idx, item) in arr.iter().enumerate() {
                        let item_ptr = format!("{child_ptr}/{idx}");
                        if let Some(item_str) = item.as_str() {
                            check_env_like_string(
                                item_str,
                                &item_ptr,
                                is_headers,
                                url_label,
                                item,
                                file,
                                ordinal,
                                findings,
                                detected_literals,
                            );
                        } else {
                            walk_r09b_node(
                                item,
                                &item_ptr,
                                file,
                                in_permissions,
                                false,
                                root,
                                ordinal,
                                findings,
                                detected_literals,
                            );
                        }
                    }
                } else if let Some(item_str) = v.as_str() {
                    check_env_like_string(
                        item_str,
                        &child_ptr,
                        is_headers,
                        url_label,
                        v,
                        file,
                        ordinal,
                        findings,
                        detected_literals,
                    );
                } else {
                    walk_r09b_node(
                        v,
                        &child_ptr,
                        file,
                        in_permissions,
                        false,
                        root,
                        ordinal,
                        findings,
                        detected_literals,
                    );
                }
            }
            "args" | "command" => {
                let url_label = if k_low == "command" {
                    "command.url"
                } else {
                    "args.url"
                };
                if let Some(arr) = v.as_array() {
                    let tokens: Vec<(&str, &JsonNode)> = arr
                        .iter()
                        .filter_map(|item| item.as_str().map(|s| (s, item)))
                        .collect();
                    check_cli_tokens_secrets(
                        &tokens,
                        &child_ptr,
                        url_label,
                        file,
                        ordinal,
                        findings,
                        detected_literals,
                    );
                    for (idx, item) in arr.iter().enumerate() {
                        if item.as_str().is_none() {
                            walk_r09b_node(
                                item,
                                &format!("{child_ptr}/{idx}"),
                                file,
                                in_permissions,
                                false,
                                root,
                                ordinal,
                                findings,
                                detected_literals,
                            );
                        }
                    }
                } else if let Some(cmd_str) = v.as_str() {
                    let owned = split_command_tokens(cmd_str);
                    let tokens: Vec<(&str, &JsonNode)> =
                        owned.iter().map(|s| (s.as_str(), v)).collect();
                    check_cli_tokens_secrets(
                        &tokens,
                        &child_ptr,
                        url_label,
                        file,
                        ordinal,
                        findings,
                        detected_literals,
                    );
                } else {
                    walk_r09b_node(
                        v,
                        &child_ptr,
                        file,
                        in_permissions,
                        false,
                        root,
                        ordinal,
                        findings,
                        detected_literals,
                    );
                }
            }
            "oauth" => {
                if let Some(oauth_map) = v.as_object() {
                    for (ok, ov) in oauth_map {
                        let op = format!("{child_ptr}/{}", json_pointer_escape(ok));
                        if ok == "client_secret" || ok == "clientSecret" {
                            let label = if ok == "clientSecret" {
                                "oauth.clientSecret"
                            } else {
                                "oauth.client_secret"
                            };
                            if let Some(cs_str) = ov.as_str() {
                                if is_plaintext_secret_literal(cs_str) {
                                    record_secret_literal(cs_str, detected_literals);
                                    emit_r09b(
                                        file,
                                        &op,
                                        label,
                                        ov,
                                        cs_str.len() as u64,
                                        ordinal,
                                        findings,
                                    );
                                }
                            } else {
                                scan_secret_subtree(
                                    ov,
                                    &op,
                                    label,
                                    file,
                                    ordinal,
                                    findings,
                                    detected_literals,
                                );
                            }
                        } else if let Some(s) = ov.as_str() {
                            if is_url_like_key(ok) && url_has_embedded_secret(s, detected_literals)
                            {
                                emit_r09b(file, &op, ok, ov, s.len() as u64, ordinal, findings);
                            } else if is_secret_suspect_key(ok)
                                && !(looks_like_url_or_proto_relative(s) && is_url_like_key(ok))
                                && !is_non_secret_mode_value(ok, s)
                                && is_plaintext_secret_literal(s)
                            {
                                record_secret_literal(s, detected_literals);
                                emit_r09b(file, &op, ok, ov, s.len() as u64, ordinal, findings);
                            }
                        } else {
                            walk_r09b_node(
                                ov,
                                &op,
                                file,
                                in_permissions,
                                false,
                                root,
                                ordinal,
                                findings,
                                detected_literals,
                            );
                        }
                    }
                } else if let Some(oauth_str) = v.as_str() {
                    check_oauth_string_literal(
                        oauth_str,
                        &child_ptr,
                        "oauth",
                        v,
                        file,
                        ordinal,
                        findings,
                        detected_literals,
                    );
                } else if let Some(arr) = v.as_array() {
                    for (idx, item) in arr.iter().enumerate() {
                        let item_ptr = format!("{child_ptr}/{idx}");
                        if let Some(s) = item.as_str() {
                            check_oauth_string_literal(
                                s,
                                &item_ptr,
                                "oauth",
                                item,
                                file,
                                ordinal,
                                findings,
                                detected_literals,
                            );
                        } else {
                            walk_r09b_node(
                                item,
                                &item_ptr,
                                file,
                                in_permissions,
                                false,
                                root,
                                ordinal,
                                findings,
                                detected_literals,
                            );
                        }
                    }
                } else {
                    walk_r09b_node(
                        v,
                        &child_ptr,
                        file,
                        in_permissions,
                        false,
                        root,
                        ordinal,
                        findings,
                        detected_literals,
                    );
                }
            }
            "permission" | "permissions" => {
                walk_r09b_node(
                    v,
                    &child_ptr,
                    file,
                    true,
                    false,
                    root,
                    ordinal,
                    findings,
                    detected_literals,
                );
            }
            _ => {
                if is_non_secret_claude_state_string(file, claude_home_state_file, pointer, k, v) {
                    continue;
                }
                if let Some(val_str) = v.as_str() {
                    if in_permissions && is_permission_effect_value(val_str) {
                        continue;
                    }
                    let looks_url = looks_like_url_or_proto_relative(val_str);
                    if is_url_like_key(k) {
                        if url_has_embedded_secret(val_str, detected_literals) {
                            emit_r09b(
                                file,
                                &child_ptr,
                                k,
                                v,
                                val_str.len() as u64,
                                ordinal,
                                findings,
                            );
                        }
                        continue;
                    }
                    if looks_url && url_has_embedded_secret(val_str, detected_literals) {
                        emit_r09b(
                            file,
                            &child_ptr,
                            k,
                            v,
                            val_str.len() as u64,
                            ordinal,
                            findings,
                        );
                        continue;
                    }
                    let is_local_provider_api_key =
                        is_opencode_local_provider_placeholder(root, file, pointer, k, val_str);
                    if is_secret_suspect_key(k)
                        && !is_non_secret_mode_value(k, val_str)
                        && is_plaintext_secret_literal(val_str)
                        && !is_local_provider_api_key
                    {
                        record_secret_literal(val_str, detected_literals);
                        emit_r09b(
                            file,
                            &child_ptr,
                            k,
                            v,
                            val_str.len() as u64,
                            ordinal,
                            findings,
                        );
                    }
                    continue;
                }
                if is_secret_suspect_key(k) || is_url_like_key(k) {
                    scan_secret_subtree(
                        v,
                        &child_ptr,
                        k,
                        file,
                        ordinal,
                        findings,
                        detected_literals,
                    );
                } else {
                    walk_r09b_node(
                        v,
                        &child_ptr,
                        file,
                        in_permissions,
                        false,
                        root,
                        ordinal,
                        findings,
                        detected_literals,
                    );
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_r09b_kv_map(
    kv_map: &BTreeMap<String, JsonNode>,
    pointer: &str,
    file: &LoadedFile,
    root: &JsonNode,
    inherited_key: Option<&str>,
    ordinal: &mut usize,
    findings: &mut Vec<Finding>,
    detected_literals: &mut Vec<String>,
) {
    for (env_key, env_val) in kv_map {
        let entry_ptr = format!("{pointer}/{}", json_pointer_escape(env_key));
        let key_is_context = is_secret_suspect_key(env_key) || is_url_like_key(env_key);
        let effective_key = if key_is_context {
            env_key.as_str()
        } else {
            inherited_key.unwrap_or(env_key.as_str())
        };
        let descendant_key = if key_is_context {
            Some(env_key.as_str())
        } else {
            inherited_key
        };
        if let Some(val_str) = env_val.as_str() {
            let looks_url = looks_like_url_or_proto_relative(val_str);
            let has_url_secret = looks_url && url_has_embedded_secret(val_str, detected_literals);
            let is_local_placeholder =
                is_opencode_local_provider_placeholder(root, file, pointer, effective_key, val_str);
            let has_suspect_val = is_secret_suspect_key(effective_key)
                && !(looks_url && is_url_like_key(effective_key))
                && !is_non_secret_mode_value(effective_key, val_str)
                && is_plaintext_secret_literal(val_str)
                && !is_local_placeholder;
            if has_suspect_val {
                record_secret_literal(val_str, detected_literals);
            }
            if has_url_secret || has_suspect_val {
                emit_r09b(
                    file,
                    &entry_ptr,
                    effective_key,
                    env_val,
                    val_str.len() as u64,
                    ordinal,
                    findings,
                );
            }
        } else if let Some(nested_map) = env_val.as_object() {
            walk_r09b_kv_map(
                nested_map,
                &entry_ptr,
                file,
                root,
                descendant_key,
                ordinal,
                findings,
                detected_literals,
            );
        } else if let Some(arr) = env_val.as_array() {
            for (idx, item) in arr.iter().enumerate() {
                let item_ptr = format!("{entry_ptr}/{idx}");
                if let Some(item_str) = item.as_str() {
                    let looks_url = looks_like_url_or_proto_relative(item_str);
                    let has_url_secret =
                        looks_url && url_has_embedded_secret(item_str, detected_literals);
                    let has_suspect_val = is_secret_suspect_key(effective_key)
                        && !(looks_url && is_url_like_key(effective_key))
                        && !is_non_secret_mode_value(effective_key, item_str)
                        && is_plaintext_secret_literal(item_str);
                    if has_suspect_val {
                        record_secret_literal(item_str, detected_literals);
                    }
                    if has_url_secret || has_suspect_val {
                        emit_r09b(
                            file,
                            &item_ptr,
                            effective_key,
                            item,
                            item_str.len() as u64,
                            ordinal,
                            findings,
                        );
                    }
                } else if let Some(nested) = item.as_object() {
                    walk_r09b_kv_map(
                        nested,
                        &item_ptr,
                        file,
                        root,
                        descendant_key,
                        ordinal,
                        findings,
                        detected_literals,
                    );
                } else {
                    walk_r09b_node(
                        item,
                        &item_ptr,
                        file,
                        false,
                        false,
                        root,
                        ordinal,
                        findings,
                        detected_literals,
                    );
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_env_like_string(
    raw: &str,
    pointer: &str,
    is_headers: bool,
    url_label: &str,
    node: &JsonNode,
    file: &LoadedFile,
    ordinal: &mut usize,
    findings: &mut Vec<Finding>,
    detected_literals: &mut Vec<String>,
) {
    if is_headers {
        if raw.contains(':') {
            check_cli_header_value(
                raw,
                pointer,
                node,
                file,
                ordinal,
                findings,
                detected_literals,
            );
        } else if looks_like_url_or_proto_relative(raw)
            && url_has_embedded_secret(raw, detected_literals)
        {
            emit_r09b(
                file,
                pointer,
                url_label,
                node,
                raw.len() as u64,
                ordinal,
                findings,
            );
        }
    } else if looks_like_url_or_proto_relative(raw)
        && url_has_embedded_secret(raw, detected_literals)
    {
        emit_r09b(
            file,
            pointer,
            url_label,
            node,
            raw.len() as u64,
            ordinal,
            findings,
        );
    } else if raw.contains('=') {
        check_cli_env_assignment(
            raw,
            pointer,
            url_label,
            node,
            file,
            ordinal,
            findings,
            detected_literals,
        );
    }
}

fn is_benign_oauth_string(val: &str) -> bool {
    let low = val.trim().to_ascii_lowercase();
    is_cli_mode_word(&low) || matches!(low.as_str(), "off" | "on" | "disabled" | "enabled")
}

#[allow(clippy::too_many_arguments)]
fn check_oauth_string_literal(
    raw: &str,
    pointer: &str,
    field_label: &str,
    node: &JsonNode,
    file: &LoadedFile,
    ordinal: &mut usize,
    findings: &mut Vec<Finding>,
    detected_literals: &mut Vec<String>,
) {
    if looks_like_url_or_proto_relative(raw) && url_has_embedded_secret(raw, detected_literals) {
        emit_r09b(
            file,
            pointer,
            field_label,
            node,
            raw.len() as u64,
            ordinal,
            findings,
        );
    } else if is_plaintext_secret_literal(raw)
        && !is_benign_oauth_string(raw)
        && raw.trim().len() >= 8
    {
        record_secret_literal(raw, detected_literals);
        emit_r09b(
            file,
            pointer,
            field_label,
            node,
            raw.len() as u64,
            ordinal,
            findings,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_secret_subtree(
    node: &JsonNode,
    pointer: &str,
    field_label: &str,
    file: &LoadedFile,
    ordinal: &mut usize,
    findings: &mut Vec<Finding>,
    detected_literals: &mut Vec<String>,
) {
    if let Some(s) = node.as_str() {
        if looks_like_url_or_proto_relative(s) && url_has_embedded_secret(s, detected_literals) {
            emit_r09b(
                file,
                pointer,
                field_label,
                node,
                s.len() as u64,
                ordinal,
                findings,
            );
        } else if is_plaintext_secret_literal(s)
            && !is_benign_oauth_string(s)
            && s.trim().len() >= 8
        {
            record_secret_literal(s, detected_literals);
            emit_r09b(
                file,
                pointer,
                field_label,
                node,
                s.len() as u64,
                ordinal,
                findings,
            );
        }
        return;
    }
    if let Some(arr) = node.as_array() {
        for (idx, item) in arr.iter().enumerate() {
            scan_secret_subtree(
                item,
                &format!("{pointer}/{idx}"),
                field_label,
                file,
                ordinal,
                findings,
                detected_literals,
            );
        }
        return;
    }
    if let Some(obj) = node.as_object() {
        for (k, v) in obj {
            scan_secret_subtree(
                v,
                &format!("{pointer}/{}", json_pointer_escape(k)),
                field_label,
                file,
                ordinal,
                findings,
                detected_literals,
            );
        }
    }
}

fn check_cli_tokens_secrets(
    tokens: &[(&str, &JsonNode)],
    pointer: &str,
    url_label: &str,
    file: &LoadedFile,
    ordinal: &mut usize,
    findings: &mut Vec<Finding>,
    detected_literals: &mut Vec<String>,
) {
    let mut i = 0usize;
    while i < tokens.len() {
        let (arg, node) = tokens[i];
        if looks_like_url_or_proto_relative(arg) && url_has_embedded_secret(arg, detected_literals)
        {
            emit_r09b(
                file,
                &format!("{pointer}/{i}"),
                url_label,
                node,
                arg.len() as u64,
                ordinal,
                findings,
            );
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            if let Some(attached) = arg.strip_prefix("-H") {
                if !attached.is_empty() && !attached.starts_with('=') && attached.contains(':') {
                    check_cli_header_value(
                        attached,
                        &format!("{pointer}/{i}"),
                        node,
                        file,
                        ordinal,
                        findings,
                        detected_literals,
                    );
                    i += 1;
                    continue;
                }
            }
            if let Some(attached) = arg.strip_prefix("-e") {
                if !attached.is_empty() && !attached.starts_with('=') && attached.contains('=') {
                    check_cli_env_assignment(
                        attached,
                        &format!("{pointer}/{i}"),
                        url_label,
                        node,
                        file,
                        ordinal,
                        findings,
                        detected_literals,
                    );
                    i += 1;
                    continue;
                }
            }
            if let Some((flag, inline_val)) = arg.split_once('=') {
                if is_header_flag(flag) {
                    check_cli_header_value(
                        inline_val,
                        &format!("{pointer}/{i}"),
                        node,
                        file,
                        ordinal,
                        findings,
                        detected_literals,
                    );
                    i += 1;
                    continue;
                }
                if is_env_flag(flag) {
                    check_cli_env_assignment(
                        inline_val,
                        &format!("{pointer}/{i}"),
                        url_label,
                        node,
                        file,
                        ordinal,
                        findings,
                        detected_literals,
                    );
                    i += 1;
                    continue;
                }
                let key = flag.trim_start_matches('-');
                let looks_url = looks_like_url_or_proto_relative(inline_val);
                if looks_url && url_has_embedded_secret(inline_val, detected_literals) {
                    emit_r09b(
                        file,
                        &format!("{pointer}/{i}"),
                        url_label,
                        node,
                        inline_val.len() as u64,
                        ordinal,
                        findings,
                    );
                } else if is_secret_suspect_key(key)
                    && !(looks_url && is_url_like_key(key))
                    && !is_cli_mode_word(inline_val)
                    && is_plaintext_secret_literal(inline_val)
                {
                    record_secret_literal(inline_val, detected_literals);
                    emit_r09b(
                        file,
                        &format!("{pointer}/{i}"),
                        flag,
                        node,
                        inline_val.len() as u64,
                        ordinal,
                        findings,
                    );
                }
                i += 1;
                continue;
            }
            if is_header_flag(arg) && i + 1 < tokens.len() {
                let (next_val, next_node) = tokens[i + 1];
                if !next_val.starts_with('-') || next_val.contains(':') {
                    check_cli_header_value(
                        next_val,
                        &format!("{pointer}/{}", i + 1),
                        next_node,
                        file,
                        ordinal,
                        findings,
                        detected_literals,
                    );
                    i += 2;
                    continue;
                }
            }
            if is_env_flag(arg) && i + 1 < tokens.len() {
                let (next_val, next_node) = tokens[i + 1];
                if !next_val.starts_with('-') || next_val.contains('=') {
                    check_cli_env_assignment(
                        next_val,
                        &format!("{pointer}/{}", i + 1),
                        url_label,
                        next_node,
                        file,
                        ordinal,
                        findings,
                        detected_literals,
                    );
                    i += 2;
                    continue;
                }
            }
            let key = arg.trim_start_matches('-');
            if (is_secret_suspect_key(key) || is_url_like_key(key)) && i + 1 < tokens.len() {
                let (next_val, next_node) = tokens[i + 1];
                if !next_val.starts_with('-') {
                    let looks_url = looks_like_url_or_proto_relative(next_val);
                    if looks_url && url_has_embedded_secret(next_val, detected_literals) {
                        emit_r09b(
                            file,
                            &format!("{pointer}/{}", i + 1),
                            url_label,
                            next_node,
                            next_val.len() as u64,
                            ordinal,
                            findings,
                        );
                        i += 2;
                        continue;
                    } else if is_secret_suspect_key(key)
                        && !(looks_url && is_url_like_key(key))
                        && !is_cli_mode_word(next_val)
                        && is_plaintext_secret_literal(next_val)
                    {
                        record_secret_literal(next_val, detected_literals);
                        emit_r09b(
                            file,
                            &format!("{pointer}/{}", i + 1),
                            arg,
                            next_node,
                            next_val.len() as u64,
                            ordinal,
                            findings,
                        );
                        i += 2;
                        continue;
                    }
                }
            }
        } else if arg.contains('=') {
            check_cli_env_assignment(
                arg,
                &format!("{pointer}/{i}"),
                url_label,
                node,
                file,
                ordinal,
                findings,
                detected_literals,
            );
        }
        i += 1;
    }
}

fn is_permission_effect_value(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "allow" | "deny" | "ask"
    )
}

fn is_header_flag(flag: &str) -> bool {
    flag == "-H" || flag.eq_ignore_ascii_case("--header") || flag.eq_ignore_ascii_case("--headers")
}

fn is_env_flag(flag: &str) -> bool {
    flag == "-e" || flag.eq_ignore_ascii_case("--env")
}

fn check_cli_header_value(
    raw: &str,
    pointer: &str,
    node: &JsonNode,
    file: &LoadedFile,
    ordinal: &mut usize,
    findings: &mut Vec<Finding>,
    detected_literals: &mut Vec<String>,
) {
    let Some((hdr_name, hdr_val)) = raw.split_once(':') else {
        return;
    };
    let name = hdr_name.trim();
    let val = hdr_val.trim();
    let looks_url = looks_like_url_or_proto_relative(val);
    if looks_url && url_has_embedded_secret(val, detected_literals) {
        emit_r09b(
            file,
            pointer,
            name,
            node,
            val.len() as u64,
            ordinal,
            findings,
        );
    } else if is_secret_suspect_key(name)
        && !(looks_url && is_url_like_key(name))
        && !is_non_secret_mode_value(name, val)
        && is_plaintext_secret_literal(val)
    {
        record_secret_literal(val, detected_literals);
        emit_r09b(
            file,
            pointer,
            name,
            node,
            val.len() as u64,
            ordinal,
            findings,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn check_cli_env_assignment(
    raw: &str,
    pointer: &str,
    url_label: &str,
    node: &JsonNode,
    file: &LoadedFile,
    ordinal: &mut usize,
    findings: &mut Vec<Finding>,
    detected_literals: &mut Vec<String>,
) {
    let Some((raw_k, raw_v)) = raw.split_once('=') else {
        return;
    };
    let key = raw_k.trim();
    let val = raw_v.trim();
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return;
    }
    let looks_url = looks_like_url_or_proto_relative(val);
    if looks_url && url_has_embedded_secret(val, detected_literals) {
        emit_r09b(
            file,
            pointer,
            url_label,
            node,
            val.len() as u64,
            ordinal,
            findings,
        );
    } else if is_secret_suspect_key(key)
        && !(looks_url && is_url_like_key(key))
        && !is_non_secret_mode_value(key, val)
        && is_plaintext_secret_literal(val)
    {
        record_secret_literal(val, detected_literals);
        emit_r09b(
            file,
            pointer,
            key,
            node,
            val.len() as u64,
            ordinal,
            findings,
        );
    }
}

fn emit_r09b(
    file: &LoadedFile,
    pointer: &str,
    field_label: &str,
    node: &JsonNode,
    secret_len: u64,
    ordinal: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let ord = *ordinal;
    *ordinal += 1;
    findings.push(Finding {
        rule_id: "R09b".to_string(),
        fingerprint: make_fingerprint("R09b", file.layer, Some(&file.rel_path), pointer, ord),
        severity: Severity::Error,
        category: Category::Security,
        layer: file.layer,
        file: Some(file.rel_path.clone()),
        range: Some(node.range),
        related_locations: Vec::new(),
        matched_bytes: secret_len,
        est_save_bytes: 0,
        savings_scope: SavingsScope::None,
        message: format!(
            "Plaintext credential value in secret-suspect field '{field_label}' (***[REDACTED len={secret_len}])."
        ),
        suggestion:
            "Replace plaintext credential with an environment variable (${VAR} / {env:VAR}) or OpenCode {file:path} reference."
                .to_string(),
        suppressed: false,
        byte_span: Some(node.byte_span),
    });
}
