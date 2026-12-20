mod cli;
mod exemptions;
mod heuristics;

use std::collections::BTreeMap;

use crate::model::{Category, Finding, LoadedFile, SavingsScope, Severity};
use crate::parse::json::JsonNode;
use crate::rules::make_fingerprint;

use cli::{check_cli_tokens_secrets, check_env_like_string};
use exemptions::{
    is_non_secret_claude_state_string, is_opencode_local_provider_placeholder, json_pointer_escape,
};
use heuristics::{
    is_cli_mode_word, is_non_secret_mode_value, is_plaintext_secret_literal, is_secret_suspect_key,
    is_url_like_key, looks_like_url_or_proto_relative, record_secret_literal, split_command_tokens,
    url_has_embedded_secret,
};

struct R09bScanCtx<'a> {
    root: &'a JsonNode,
    file: &'a LoadedFile,
    ordinal: usize,
    findings: &'a mut Vec<Finding>,
    detected_literals: &'a mut Vec<String>,
}

impl<'a> R09bScanCtx<'a> {
    fn emit(&mut self, pointer: &str, field_label: &str, node: &JsonNode, secret_len: u64) {
        let ord = self.ordinal;
        self.ordinal += 1;
        self.findings.push(Finding {
            rule_id: "R09b".to_string(),
            fingerprint: make_fingerprint(
                "R09b",
                self.file.layer,
                Some(&self.file.rel_path),
                pointer,
                ord,
            ),
            severity: Severity::Error,
            category: Category::Security,
            layer: self.file.layer,
            file: Some(self.file.rel_path.clone()),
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
}

pub(super) fn scan_r09b_node(
    root: &JsonNode,
    file: &LoadedFile,
    claude_home_state_file: bool,
    findings: &mut Vec<Finding>,
    detected_literals: &mut Vec<String>,
) {
    let mut ctx = R09bScanCtx {
        root,
        file,
        ordinal: 0,
        findings,
        detected_literals,
    };
    walk_r09b_node(&mut ctx, root, "", false, claude_home_state_file);
}

fn walk_r09b_node(
    ctx: &mut R09bScanCtx<'_>,
    node: &JsonNode,
    pointer: &str,
    in_permissions: bool,
    claude_home_state_file: bool,
) {
    let Some(obj) = node.as_object() else {
        if let Some(arr) = node.as_array() {
            for (idx, item) in arr.iter().enumerate() {
                walk_r09b_node(
                    ctx,
                    item,
                    &format!("{pointer}/{idx}"),
                    in_permissions,
                    false,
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
                walk_env_or_headers(ctx, &k_low, v, &child_ptr, in_permissions);
            }
            "args" | "command" => {
                walk_args_or_command(ctx, &k_low, v, &child_ptr, in_permissions);
            }
            "oauth" => {
                walk_oauth(ctx, v, &child_ptr, in_permissions);
            }
            "permission" | "permissions" => {
                walk_r09b_node(ctx, v, &child_ptr, true, false);
            }
            _ => {
                walk_default_entry(
                    ctx,
                    k,
                    v,
                    pointer,
                    &child_ptr,
                    in_permissions,
                    claude_home_state_file,
                );
            }
        }
    }
}

fn walk_env_or_headers(
    ctx: &mut R09bScanCtx<'_>,
    k_low: &str,
    v: &JsonNode,
    child_ptr: &str,
    in_permissions: bool,
) {
    let is_headers = k_low == "headers";
    let url_label = if is_headers { "headers.url" } else { "env.url" };
    if let Some(kv_map) = v.as_object() {
        walk_r09b_kv_map(ctx, kv_map, child_ptr, None);
    } else if let Some(arr) = v.as_array() {
        for (idx, item) in arr.iter().enumerate() {
            let item_ptr = format!("{child_ptr}/{idx}");
            if let Some(item_str) = item.as_str() {
                check_env_like_string(ctx, item_str, &item_ptr, is_headers, url_label, item);
            } else {
                walk_r09b_node(ctx, item, &item_ptr, in_permissions, false);
            }
        }
    } else if let Some(item_str) = v.as_str() {
        check_env_like_string(ctx, item_str, child_ptr, is_headers, url_label, v);
    } else {
        walk_r09b_node(ctx, v, child_ptr, in_permissions, false);
    }
}

fn walk_args_or_command(
    ctx: &mut R09bScanCtx<'_>,
    k_low: &str,
    v: &JsonNode,
    child_ptr: &str,
    in_permissions: bool,
) {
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
        check_cli_tokens_secrets(ctx, &tokens, child_ptr, url_label);
        for (idx, item) in arr.iter().enumerate() {
            if item.as_str().is_none() {
                walk_r09b_node(
                    ctx,
                    item,
                    &format!("{child_ptr}/{idx}"),
                    in_permissions,
                    false,
                );
            }
        }
    } else if let Some(cmd_str) = v.as_str() {
        let owned = split_command_tokens(cmd_str);
        let tokens: Vec<(&str, &JsonNode)> = owned.iter().map(|s| (s.as_str(), v)).collect();
        check_cli_tokens_secrets(ctx, &tokens, child_ptr, url_label);
    } else {
        walk_r09b_node(ctx, v, child_ptr, in_permissions, false);
    }
}

fn walk_oauth(ctx: &mut R09bScanCtx<'_>, v: &JsonNode, child_ptr: &str, in_permissions: bool) {
    if let Some(oauth_map) = v.as_object() {
        for (ok, ov) in oauth_map {
            let op = format!("{child_ptr}/{}", json_pointer_escape(ok));
            walk_oauth_entry(ctx, ok, ov, &op, in_permissions);
        }
    } else if let Some(oauth_str) = v.as_str() {
        check_oauth_string_literal(ctx, oauth_str, child_ptr, "oauth", v);
    } else if let Some(arr) = v.as_array() {
        for (idx, item) in arr.iter().enumerate() {
            let item_ptr = format!("{child_ptr}/{idx}");
            if let Some(s) = item.as_str() {
                check_oauth_string_literal(ctx, s, &item_ptr, "oauth", item);
            } else {
                walk_r09b_node(ctx, item, &item_ptr, in_permissions, false);
            }
        }
    } else {
        walk_r09b_node(ctx, v, child_ptr, in_permissions, false);
    }
}

fn walk_oauth_entry(
    ctx: &mut R09bScanCtx<'_>,
    ok: &str,
    ov: &JsonNode,
    op: &str,
    in_permissions: bool,
) {
    if ok == "client_secret" || ok == "clientSecret" {
        let label = if ok == "clientSecret" {
            "oauth.clientSecret"
        } else {
            "oauth.client_secret"
        };
        if let Some(cs_str) = ov.as_str() {
            if is_plaintext_secret_literal(cs_str) {
                record_secret_literal(cs_str, ctx.detected_literals);
                ctx.emit(op, label, ov, cs_str.len() as u64);
            }
        } else {
            scan_secret_subtree(ctx, ov, op, label);
        }
        return;
    }
    if let Some(s) = ov.as_str() {
        if is_url_like_key(ok) && url_has_embedded_secret(s, ctx.detected_literals) {
            ctx.emit(op, ok, ov, s.len() as u64);
        } else if is_secret_suspect_key(ok)
            && !(looks_like_url_or_proto_relative(s) && is_url_like_key(ok))
            && !is_non_secret_mode_value(ok, s)
            && is_plaintext_secret_literal(s)
        {
            record_secret_literal(s, ctx.detected_literals);
            ctx.emit(op, ok, ov, s.len() as u64);
        }
        return;
    }
    walk_r09b_node(ctx, ov, op, in_permissions, false);
}

fn walk_default_entry(
    ctx: &mut R09bScanCtx<'_>,
    k: &str,
    v: &JsonNode,
    pointer: &str,
    child_ptr: &str,
    in_permissions: bool,
    claude_home_state_file: bool,
) {
    if is_non_secret_claude_state_string(ctx.file, claude_home_state_file, pointer, k, v) {
        return;
    }
    if let Some(val_str) = v.as_str() {
        walk_default_scalar(ctx, k, val_str, v, pointer, child_ptr, in_permissions);
        return;
    }
    if is_secret_suspect_key(k) || is_url_like_key(k) {
        scan_secret_subtree(ctx, v, child_ptr, k);
    } else {
        walk_r09b_node(ctx, v, child_ptr, in_permissions, false);
    }
}

fn walk_default_scalar(
    ctx: &mut R09bScanCtx<'_>,
    k: &str,
    val_str: &str,
    v: &JsonNode,
    pointer: &str,
    child_ptr: &str,
    in_permissions: bool,
) {
    if in_permissions && is_permission_effect_value(val_str) {
        return;
    }
    let looks_url = looks_like_url_or_proto_relative(val_str);
    if is_url_like_key(k) {
        if url_has_embedded_secret(val_str, ctx.detected_literals) {
            ctx.emit(child_ptr, k, v, val_str.len() as u64);
        }
        return;
    }
    if looks_url && url_has_embedded_secret(val_str, ctx.detected_literals) {
        ctx.emit(child_ptr, k, v, val_str.len() as u64);
        return;
    }
    let is_local_provider_api_key =
        is_opencode_local_provider_placeholder(ctx.root, ctx.file, pointer, k, val_str);
    if is_secret_suspect_key(k)
        && !is_non_secret_mode_value(k, val_str)
        && is_plaintext_secret_literal(val_str)
        && !is_local_provider_api_key
    {
        record_secret_literal(val_str, ctx.detected_literals);
        ctx.emit(child_ptr, k, v, val_str.len() as u64);
    }
}

fn walk_r09b_kv_map(
    ctx: &mut R09bScanCtx<'_>,
    kv_map: &BTreeMap<String, JsonNode>,
    pointer: &str,
    inherited_key: Option<&str>,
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
            check_kv_scalar(
                ctx,
                pointer,
                &entry_ptr,
                effective_key,
                val_str,
                env_val,
                true,
            );
        } else if let Some(nested_map) = env_val.as_object() {
            walk_r09b_kv_map(ctx, nested_map, &entry_ptr, descendant_key);
        } else if let Some(arr) = env_val.as_array() {
            walk_kv_array(ctx, arr, pointer, &entry_ptr, effective_key, descendant_key);
        }
    }
}

fn walk_kv_array(
    ctx: &mut R09bScanCtx<'_>,
    arr: &[JsonNode],
    parent_pointer: &str,
    entry_ptr: &str,
    effective_key: &str,
    descendant_key: Option<&str>,
) {
    for (idx, item) in arr.iter().enumerate() {
        let item_ptr = format!("{entry_ptr}/{idx}");
        if let Some(item_str) = item.as_str() {
            check_kv_scalar(
                ctx,
                parent_pointer,
                &item_ptr,
                effective_key,
                item_str,
                item,
                false,
            );
        } else if let Some(nested) = item.as_object() {
            walk_r09b_kv_map(ctx, nested, &item_ptr, descendant_key);
        } else {
            walk_r09b_node(ctx, item, &item_ptr, false, false);
        }
    }
}

fn check_kv_scalar(
    ctx: &mut R09bScanCtx<'_>,
    parent_pointer: &str,
    entry_ptr: &str,
    effective_key: &str,
    val_str: &str,
    node: &JsonNode,
    allow_local_provider_placeholder: bool,
) {
    let looks_url = looks_like_url_or_proto_relative(val_str);
    let has_url_secret = looks_url && url_has_embedded_secret(val_str, ctx.detected_literals);
    let is_local_placeholder = allow_local_provider_placeholder
        && is_opencode_local_provider_placeholder(
            ctx.root,
            ctx.file,
            parent_pointer,
            effective_key,
            val_str,
        );
    let has_suspect_val = is_secret_suspect_key(effective_key)
        && !(looks_url && is_url_like_key(effective_key))
        && !is_non_secret_mode_value(effective_key, val_str)
        && is_plaintext_secret_literal(val_str)
        && !is_local_placeholder;
    if has_suspect_val {
        record_secret_literal(val_str, ctx.detected_literals);
    }
    if has_url_secret || has_suspect_val {
        ctx.emit(entry_ptr, effective_key, node, val_str.len() as u64);
    }
}

fn is_benign_oauth_string(val: &str) -> bool {
    let low = val.trim().to_ascii_lowercase();
    is_cli_mode_word(&low) || matches!(low.as_str(), "off" | "on" | "disabled" | "enabled")
}

fn is_permission_effect_value(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "allow" | "deny" | "ask"
    )
}

fn check_oauth_string_literal(
    ctx: &mut R09bScanCtx<'_>,
    raw: &str,
    pointer: &str,
    field_label: &str,
    node: &JsonNode,
) {
    if looks_like_url_or_proto_relative(raw) && url_has_embedded_secret(raw, ctx.detected_literals)
    {
        ctx.emit(pointer, field_label, node, raw.len() as u64);
    } else if is_plaintext_secret_literal(raw)
        && !is_benign_oauth_string(raw)
        && raw.trim().len() >= 8
    {
        record_secret_literal(raw, ctx.detected_literals);
        ctx.emit(pointer, field_label, node, raw.len() as u64);
    }
}

fn scan_secret_subtree(
    ctx: &mut R09bScanCtx<'_>,
    node: &JsonNode,
    pointer: &str,
    field_label: &str,
) {
    if let Some(s) = node.as_str() {
        check_oauth_string_literal(ctx, s, pointer, field_label, node);
        return;
    }
    if let Some(arr) = node.as_array() {
        for (idx, item) in arr.iter().enumerate() {
            scan_secret_subtree(ctx, item, &format!("{pointer}/{idx}"), field_label);
        }
        return;
    }
    if let Some(obj) = node.as_object() {
        for (k, v) in obj {
            scan_secret_subtree(
                ctx,
                v,
                &format!("{pointer}/{}", json_pointer_escape(k)),
                field_label,
            );
        }
    }
}
