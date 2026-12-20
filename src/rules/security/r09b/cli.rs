use crate::parse::json::JsonNode;

use super::heuristics::{
    is_cli_mode_word, is_non_secret_mode_value, is_plaintext_secret_literal, is_secret_suspect_key,
    is_url_like_key, looks_like_url_or_proto_relative, record_secret_literal,
    url_has_embedded_secret,
};
use super::R09bScanCtx;

pub(super) fn check_env_like_string(
    ctx: &mut R09bScanCtx<'_>,
    raw: &str,
    pointer: &str,
    is_headers: bool,
    url_label: &str,
    node: &JsonNode,
) {
    if is_headers {
        if raw.contains(':') {
            check_cli_header_value(ctx, raw, pointer, node);
        } else if looks_like_url_or_proto_relative(raw)
            && url_has_embedded_secret(raw, ctx.detected_literals)
        {
            ctx.emit(pointer, url_label, node, raw.len() as u64);
        }
        return;
    }
    if looks_like_url_or_proto_relative(raw) && url_has_embedded_secret(raw, ctx.detected_literals)
    {
        ctx.emit(pointer, url_label, node, raw.len() as u64);
    } else if raw.contains('=') {
        check_cli_env_assignment(ctx, raw, pointer, url_label, node);
    }
}

pub(super) fn check_cli_tokens_secrets(
    ctx: &mut R09bScanCtx<'_>,
    tokens: &[(&str, &JsonNode)],
    pointer: &str,
    url_label: &str,
) {
    let mut i = 0usize;
    while i < tokens.len() {
        let (arg, node) = tokens[i];
        let tok_ptr = format!("{pointer}/{i}");
        if looks_like_url_or_proto_relative(arg)
            && url_has_embedded_secret(arg, ctx.detected_literals)
        {
            ctx.emit(&tok_ptr, url_label, node, arg.len() as u64);
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            i += check_cli_flag_token(ctx, tokens, i, pointer, &tok_ptr, url_label);
            continue;
        }
        if arg.contains('=') {
            check_cli_env_assignment(ctx, arg, &tok_ptr, url_label, node);
        }
        i += 1;
    }
}

fn check_cli_flag_token(
    ctx: &mut R09bScanCtx<'_>,
    tokens: &[(&str, &JsonNode)],
    idx: usize,
    pointer: &str,
    tok_ptr: &str,
    url_label: &str,
) -> usize {
    let (arg, node) = tokens[idx];
    if let Some(attached) = arg.strip_prefix("-H") {
        if !attached.is_empty() && !attached.starts_with('=') && attached.contains(':') {
            check_cli_header_value(ctx, attached, tok_ptr, node);
            return 1;
        }
    }
    if let Some(attached) = arg.strip_prefix("-e") {
        if !attached.is_empty() && !attached.starts_with('=') && attached.contains('=') {
            check_cli_env_assignment(ctx, attached, tok_ptr, url_label, node);
            return 1;
        }
    }
    if let Some((flag, inline_val)) = arg.split_once('=') {
        check_cli_inline_flag(ctx, flag, inline_val, tok_ptr, url_label, node);
        return 1;
    }
    if idx + 1 >= tokens.len() {
        return 1;
    }
    let (next_val, next_node) = tokens[idx + 1];
    let next_ptr = format!("{pointer}/{}", idx + 1);
    if is_header_flag(arg) && (!next_val.starts_with('-') || next_val.contains(':')) {
        check_cli_header_value(ctx, next_val, &next_ptr, next_node);
        return 2;
    }
    if is_env_flag(arg) && (!next_val.starts_with('-') || next_val.contains('=')) {
        check_cli_env_assignment(ctx, next_val, &next_ptr, url_label, next_node);
        return 2;
    }
    let key = arg.trim_start_matches('-');
    if (is_secret_suspect_key(key) || is_url_like_key(key))
        && !next_val.starts_with('-')
        && check_cli_key_value(ctx, arg, key, next_val, &next_ptr, url_label, next_node)
    {
        return 2;
    }
    1
}

fn check_cli_inline_flag(
    ctx: &mut R09bScanCtx<'_>,
    flag: &str,
    inline_val: &str,
    tok_ptr: &str,
    url_label: &str,
    node: &JsonNode,
) {
    if is_header_flag(flag) {
        check_cli_header_value(ctx, inline_val, tok_ptr, node);
        return;
    }
    if is_env_flag(flag) {
        check_cli_env_assignment(ctx, inline_val, tok_ptr, url_label, node);
        return;
    }
    let key = flag.trim_start_matches('-');
    check_cli_key_value(ctx, flag, key, inline_val, tok_ptr, url_label, node);
}

fn check_cli_key_value(
    ctx: &mut R09bScanCtx<'_>,
    label: &str,
    key: &str,
    val: &str,
    pointer: &str,
    url_label: &str,
    node: &JsonNode,
) -> bool {
    let looks_url = looks_like_url_or_proto_relative(val);
    if looks_url && url_has_embedded_secret(val, ctx.detected_literals) {
        ctx.emit(pointer, url_label, node, val.len() as u64);
        return true;
    }
    if is_secret_suspect_key(key)
        && !(looks_url && is_url_like_key(key))
        && !is_cli_mode_word(val)
        && is_plaintext_secret_literal(val)
    {
        record_secret_literal(val, ctx.detected_literals);
        ctx.emit(pointer, label, node, val.len() as u64);
        return true;
    }
    false
}

fn is_header_flag(flag: &str) -> bool {
    flag == "-H" || flag.eq_ignore_ascii_case("--header") || flag.eq_ignore_ascii_case("--headers")
}

fn is_env_flag(flag: &str) -> bool {
    flag == "-e" || flag.eq_ignore_ascii_case("--env")
}

pub(super) fn check_cli_header_value(
    ctx: &mut R09bScanCtx<'_>,
    raw: &str,
    pointer: &str,
    node: &JsonNode,
) {
    let Some((hdr_name, hdr_val)) = raw.split_once(':') else {
        return;
    };
    let name = hdr_name.trim();
    let val = hdr_val.trim();
    let looks_url = looks_like_url_or_proto_relative(val);
    if looks_url && url_has_embedded_secret(val, ctx.detected_literals) {
        ctx.emit(pointer, name, node, val.len() as u64);
    } else if is_secret_suspect_key(name)
        && !(looks_url && is_url_like_key(name))
        && !is_non_secret_mode_value(name, val)
        && is_plaintext_secret_literal(val)
    {
        record_secret_literal(val, ctx.detected_literals);
        ctx.emit(pointer, name, node, val.len() as u64);
    }
}

pub(super) fn check_cli_env_assignment(
    ctx: &mut R09bScanCtx<'_>,
    raw: &str,
    pointer: &str,
    url_label: &str,
    node: &JsonNode,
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
    if looks_url && url_has_embedded_secret(val, ctx.detected_literals) {
        ctx.emit(pointer, url_label, node, val.len() as u64);
    } else if is_secret_suspect_key(key)
        && !(looks_url && is_url_like_key(key))
        && !is_non_secret_mode_value(key, val)
        && is_plaintext_secret_literal(val)
    {
        record_secret_literal(val, ctx.detected_literals);
        ctx.emit(pointer, key, node, val.len() as u64);
    }
}
