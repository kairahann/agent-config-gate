use crate::parse::json::JsonNode;
use crate::rules::shell_spec;

use super::heuristics::{
    is_cli_mode_word, is_non_secret_mode_value, is_plaintext_secret_literal, is_secret_suspect_key,
    is_url_like_key, looks_like_url_or_proto_relative, record_secret_literal, split_command_tokens,
    url_has_embedded_secret,
};
use super::R09bScanCtx;

const MAX_SHELL_PAYLOAD_DEPTH: usize = 12;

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
    curl_hint: bool,
) {
    check_cli_tokens_inner(ctx, tokens, pointer, url_label, curl_hint, 0, true);
}

fn is_curl_control_flow_prefix(tok: &str) -> bool {
    shell_spec::is_shell_control_flow_keyword(tok.trim())
}

fn strip_leading_curl_wrapper_punct(tok: &str) -> &str {
    tok.trim_matches(['"', '\'']).trim_start_matches(['(', '{'])
}

fn tokens_start_with_curl(tokens: &[(&str, &JsonNode)]) -> bool {
    let mut idx = 0usize;
    while idx < tokens.len() && is_curl_control_flow_prefix(tokens[idx].0) {
        idx += 1;
    }
    let rest = &tokens[idx..];
    let Some((first, _)) = rest.first() else {
        return false;
    };
    let first = strip_leading_curl_wrapper_punct(first);
    if is_curl_base(first) {
        return true;
    }
    if !shell_spec::starts_with_wrapper_or_env(first) {
        return false;
    }
    let mut owned: Vec<String> = rest.iter().map(|(s, _)| (*s).to_string()).collect();
    owned[0] = first.to_string();
    let (unwrapped, _) = shell_spec::unwrap_launch_wrappers(&owned);
    unwrapped.first().is_some_and(|t| is_curl_base(t))
}

fn is_curl_base(tok: &str) -> bool {
    let t = tok.trim_matches(['"', '\'']).trim_start_matches(['(', '{']);
    let base = t.rsplit(['/', '\\']).next().unwrap_or(t);
    let low = base.to_ascii_lowercase();
    let stem = low.strip_suffix(".exe").unwrap_or(low.as_str());
    if stem == "curl" {
        return true;
    }
    if !t.contains(':') && !t.starts_with("\\\\") && t.contains('\\') {
        let last_seg = t.rsplit('/').next().unwrap_or(t);
        let stripped: String = last_seg.chars().filter(|&c| c != '\\').collect();
        let low = stripped.to_ascii_lowercase();
        return low == "curl" || low == "curl.exe";
    }
    false
}

pub(super) fn is_curl_command_parts(parts: &[String]) -> bool {
    let mut idx = 0usize;
    while idx < parts.len() && is_curl_control_flow_prefix(&parts[idx]) {
        idx += 1;
    }
    let Some(first) = parts.get(idx) else {
        return false;
    };
    let first = strip_leading_curl_wrapper_punct(first);
    if is_curl_base(first) {
        return true;
    }
    if !shell_spec::starts_with_wrapper_or_env(first) {
        return false;
    }
    let mut owned: Vec<String> = parts[idx..].to_vec();
    owned[0] = first.to_string();
    let (unwrapped, _) = shell_spec::unwrap_launch_wrappers(&owned);
    unwrapped.first().is_some_and(|t| is_curl_base(t))
}

fn is_subcommand_separator_token(tok: &str) -> bool {
    matches!(tok.trim(), "|" | "|&" | "&&" | "||" | ";" | "&")
}

fn is_env_assignment_arg(tok: &str) -> bool {
    shell_spec::is_env_assignment_token(tok)
}

fn find_cmd_sub_marker(s: &str) -> Option<(usize, char)> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
            return Some((i, '('));
        }
        if bytes[i] == b'`' {
            return Some((i, '`'));
        }
        i += 1;
    }
    None
}

fn scan_paren_segment(seg: &str, depth: &mut usize, inner: &mut String) -> bool {
    for ch in seg.chars() {
        if ch == '(' {
            *depth += 1;
            inner.push(ch);
        } else if ch == ')' {
            *depth -= 1;
            if *depth == 0 {
                return true;
            }
            inner.push(ch);
        } else {
            inner.push(ch);
        }
    }
    false
}

fn extract_cmd_substitution(tokens: &[(&str, &JsonNode)], start: usize) -> Option<(String, usize)> {
    let (first, _) = *tokens.get(start)?;
    let (marker_pos, marker) = find_cmd_sub_marker(first)?;
    let limit = (start + 48).min(tokens.len() - 1);
    if marker == '`' {
        let after = &first[marker_pos + 1..];
        if let Some(close) = after.find('`') {
            return Some((after[..close].to_string(), start));
        }
        let mut inner = after.to_string();
        let end = (limit + 1).min(tokens.len());
        for (k, (t, _)) in tokens.iter().enumerate().take(end).skip(start + 1) {
            if !inner.is_empty() {
                inner.push(' ');
            }
            if let Some(close) = t.find('`') {
                inner.push_str(&t[..close]);
                return Some((inner, k));
            }
            inner.push_str(t);
        }
        return None;
    }
    let after = &first[marker_pos + 2..];
    let mut inner = String::new();
    let mut depth = 1usize;
    if scan_paren_segment(after, &mut depth, &mut inner) {
        return Some((inner, start));
    }
    let end = (limit + 1).min(tokens.len());
    for (k, (t, _)) in tokens.iter().enumerate().take(end).skip(start + 1) {
        inner.push(' ');
        if scan_paren_segment(t, &mut depth, &mut inner) {
            return Some((inner, k));
        }
    }
    None
}

fn check_cli_tokens_inner(
    ctx: &mut R09bScanCtx<'_>,
    tokens: &[(&str, &JsonNode)],
    pointer: &str,
    url_label: &str,
    curl_hint: bool,
    depth: usize,
    allow_env_split: bool,
) {
    if tokens.is_empty() {
        return;
    }
    if tokens.iter().any(|(t, _)| is_subcommand_separator_token(t)) {
        let mut start = 0usize;
        for idx in 0..=tokens.len() {
            let boundary = idx == tokens.len() || is_subcommand_separator_token(tokens[idx].0);
            if boundary {
                let slice = &tokens[start..idx];
                if !slice.is_empty() {
                    check_cli_tokens_inner(
                        ctx,
                        slice,
                        pointer,
                        url_label,
                        curl_hint,
                        depth,
                        allow_env_split,
                    );
                }
                start = idx + 1;
            }
        }
        return;
    }
    if allow_env_split
        && tokens
            .first()
            .is_some_and(|(t, _)| shell_spec::starts_with_wrapper_or_env(t))
    {
        let owned: Vec<String> = tokens.iter().map(|(s, _)| (*s).to_string()).collect();
        let (expanded, stripped) = shell_spec::unwrap_launch_wrappers(&owned);
        if stripped && !expanded.is_empty() && expanded.as_ref() != owned.as_slice() {
            let is_suffix = owned.len() >= expanded.len()
                && owned[owned.len() - expanded.len()..] == expanded[..];
            if !is_suffix {
                let mut k = 0usize;
                while k < tokens.len() && is_env_assignment_arg(tokens[k].0) {
                    let tok_ptr = format!("{pointer}/{k}");
                    check_cli_env_assignment(ctx, tokens[k].0, &tok_ptr, url_label, tokens[k].1);
                    k += 1;
                }
                let node = tokens[0].1;
                let expanded_tokens: Vec<(&str, &JsonNode)> =
                    expanded.iter().map(|s| (s.as_str(), node)).collect();
                check_cli_tokens_inner(
                    ctx,
                    &expanded_tokens,
                    pointer,
                    url_label,
                    curl_hint,
                    depth,
                    false,
                );
                return;
            }
        }
    }
    let is_curl_cmd = curl_hint || tokens_start_with_curl(tokens);
    let mut i = 0usize;
    while i < tokens.len() {
        let (arg, node) = tokens[i];
        let tok_ptr = format!("{pointer}/{i}");
        if depth < MAX_SHELL_PAYLOAD_DEPTH {
            if let Some((inner, end_idx)) = extract_cmd_substitution(tokens, i) {
                check_shell_payload(ctx, &inner, &tok_ptr, url_label, node, depth + 1);
                if end_idx > i {
                    i = end_idx + 1;
                    continue;
                }
            }
        }
        if depth < MAX_SHELL_PAYLOAD_DEPTH && is_shell_bin(arg) {
            let shell_base = arg
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(arg)
                .to_ascii_lowercase();
            let is_any_ps = shell_spec::is_powershell_bin(&shell_base);
            let is_cmd_shell = shell_spec::is_cmd_bin(arg);
            let mut j = i + 1;
            let mut found_cmd: Option<usize> = None;
            let mut attached_scanned_until: Option<usize> = None;
            while j < tokens.len() && j <= i + 32 {
                let tok = tokens[j].0;
                let tok_low = tok.to_ascii_lowercase();
                let next_tok = tokens.get(j + 1).map(|(n, _)| *n);
                if is_cmd_shell {
                    if let Some(payload) = shell_spec::extract_attached_cmd_payload(tok) {
                        let payload_ptr = format!("{pointer}/{j}");
                        if j + 1 < tokens.len() {
                            let split = split_command_tokens(payload);
                            let payload_parts: Vec<&str> = if split.len() <= 1 {
                                vec![payload]
                            } else {
                                split.iter().map(String::as_str).collect()
                            };
                            let mut combined: Vec<(&str, &JsonNode)> = payload_parts
                                .into_iter()
                                .map(|part| (part, tokens[j].1))
                                .collect();
                            combined.extend_from_slice(&tokens[j + 1..]);
                            check_cli_tokens_inner(
                                ctx,
                                &combined,
                                pointer,
                                url_label,
                                false,
                                depth + 1,
                                true,
                            );
                            return;
                        }
                        check_shell_payload(
                            ctx,
                            payload,
                            &payload_ptr,
                            url_label,
                            tokens[j].1,
                            depth + 1,
                        );
                        attached_scanned_until = Some(j + 1);
                        break;
                    }
                }
                if shell_spec::is_shell_two_token_flag(&shell_base, &tok_low, next_tok) {
                    j += 2;
                    continue;
                }
                if shell_spec::is_shell_cmd_flag(tok, is_any_ps) {
                    if j + 1 < tokens.len() {
                        found_cmd = Some(j + 1);
                    }
                    break;
                }
                if (tok.starts_with('-') && tok.len() >= 2 && tok != "--")
                    || (tok.starts_with('+') && tok.len() >= 2)
                    || (tok.starts_with('/') && tok.len() >= 2)
                {
                    j += 1;
                    continue;
                }
                break;
            }
            if let Some(next_i) = attached_scanned_until {
                i = next_i;
                continue;
            }
            if let Some(payload_idx) = found_cmd {
                let (payload, payload_node) = tokens[payload_idx];
                let payload_ptr = format!("{pointer}/{payload_idx}");
                if (is_cmd_shell || is_any_ps) && payload_idx + 1 < tokens.len() {
                    if payload
                        .chars()
                        .any(|c| c.is_whitespace() || matches!(c, '&' | '|' | ';'))
                    {
                        check_shell_payload(
                            ctx,
                            payload,
                            &payload_ptr,
                            url_label,
                            payload_node,
                            depth + 1,
                        );
                    }
                    check_cli_tokens_inner(
                        ctx,
                        &tokens[payload_idx..],
                        pointer,
                        url_label,
                        false,
                        depth + 1,
                        true,
                    );
                    return;
                }
                check_shell_payload(
                    ctx,
                    payload,
                    &payload_ptr,
                    url_label,
                    payload_node,
                    depth + 1,
                );
                i = payload_idx + 1;
                continue;
            }
        }
        if looks_like_url_or_proto_relative(arg)
            && url_has_embedded_secret(arg, ctx.detected_literals)
        {
            ctx.emit(&tok_ptr, url_label, node, arg.len() as u64);
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            i += check_cli_flag_token(ctx, tokens, i, pointer, &tok_ptr, url_label, is_curl_cmd);
            continue;
        }
        if arg.contains('=') {
            check_cli_env_assignment(ctx, arg, &tok_ptr, url_label, node);
        }
        i += 1;
    }
}

pub(super) fn is_shell_bin(arg: &str) -> bool {
    shell_spec::is_any_shell_bin(arg)
}

pub(super) fn split_shell_subcommands(payload: &str) -> Vec<String> {
    let mut subs = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut chars = payload.chars().peekable();
    let push_sub = |subs: &mut Vec<String>, cur: &mut String| {
        let t = cur.trim();
        if !t.is_empty() {
            subs.push(t.to_string());
        }
        cur.clear();
    };
    while let Some(ch) = chars.next() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            cur.push(ch);
            escaped = true;
            continue;
        }
        match quote {
            Some(q) if ch == q => {
                cur.push(ch);
                quote = None;
            }
            Some(_) => cur.push(ch),
            None if ch == '"' || ch == '\'' => {
                cur.push(ch);
                quote = Some(ch);
            }
            None if ch == ';' || ch == '\n' || ch == '\r' => {
                push_sub(&mut subs, &mut cur);
            }
            None if ch == '|' => {
                if matches!(chars.peek(), Some('|' | '&')) {
                    chars.next();
                }
                push_sub(&mut subs, &mut cur);
            }
            None if ch == '&' => {
                if chars.peek() == Some(&'&') {
                    chars.next();
                    push_sub(&mut subs, &mut cur);
                } else if cur.ends_with('>') || cur.ends_with('<') || chars.peek() == Some(&'>') {
                    cur.push(ch);
                } else {
                    push_sub(&mut subs, &mut cur);
                }
            }
            None => cur.push(ch),
        }
    }
    push_sub(&mut subs, &mut cur);
    subs
}

fn check_shell_payload(
    ctx: &mut R09bScanCtx<'_>,
    payload: &str,
    pointer: &str,
    url_label: &str,
    node: &JsonNode,
    depth: usize,
) {
    for sub in split_shell_subcommands(payload) {
        let mut owned = split_command_tokens(&sub);
        if owned
            .first()
            .is_some_and(|w| w.eq_ignore_ascii_case("export") || w.eq_ignore_ascii_case("set"))
        {
            owned.remove(0);
        }
        if owned.is_empty() {
            continue;
        }
        let tokens: Vec<(&str, &JsonNode)> = owned.iter().map(|s| (s.as_str(), node)).collect();
        check_cli_tokens_inner(ctx, &tokens, pointer, url_label, false, depth, true);
    }
}

fn check_cli_flag_token(
    ctx: &mut R09bScanCtx<'_>,
    tokens: &[(&str, &JsonNode)],
    idx: usize,
    pointer: &str,
    tok_ptr: &str,
    url_label: &str,
    is_curl_cmd: bool,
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
    if let Some(attached) = arg.strip_prefix("-u") {
        let low = arg.to_ascii_lowercase();
        let is_long_short_alias =
            low.starts_with("-url=") || low == "-url" || low.starts_with("-user=");
        if !attached.is_empty()
            && !attached.starts_with('=')
            && !is_long_short_alias
            && attached.contains(':')
        {
            check_curl_user_value(ctx, attached, tok_ptr, node);
            return 1;
        }
    }
    if is_curl_cmd {
        if let Some(attached) = arg.strip_prefix("-b") {
            let low = arg.to_ascii_lowercase();
            if !attached.is_empty()
                && !attached.starts_with('=')
                && !low.starts_with("-bearer")
                && attached.contains('=')
            {
                check_cookie_value(ctx, attached, tok_ptr, node, attached.len() as u64);
                return 1;
            }
        }
        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() >= 2 {
            let bytes = arg.as_bytes();
            for k in 1..bytes.len() {
                match bytes[k] {
                    b's' | b'S' | b'L' | b'f' | b'k' | b'i' | b'I' | b'v' | b'g' | b'G' | b'N'
                    | b'O' | b'R' | b'J' | b'4' | b'6' | b'0' | b'a' | b'q' | b'Z' | b'l'
                    | b'n' | b'B' | b'j' | b'#' => continue,
                    b'H' | b'b' | b'u' => {
                        let flag_byte = bytes[k];
                        let rest = &arg[k + 1..];
                        if !rest.is_empty() {
                            match flag_byte {
                                b'H' if rest.contains(':') => {
                                    check_cli_header_value(ctx, rest, tok_ptr, node);
                                }
                                b'u' if rest.contains(':') => {
                                    check_curl_user_value(ctx, rest, tok_ptr, node);
                                }
                                b'b' if rest.contains('=') => {
                                    let cookie_raw = rest.strip_prefix('=').unwrap_or(rest);
                                    check_cookie_value(
                                        ctx,
                                        cookie_raw,
                                        tok_ptr,
                                        node,
                                        rest.len() as u64,
                                    );
                                }
                                _ => {}
                            }
                            return 1;
                        }
                        if idx + 1 < tokens.len() {
                            let (next_val, next_node) = tokens[idx + 1];
                            let next_ptr = format!("{pointer}/{}", idx + 1);
                            match flag_byte {
                                b'H' if !next_val.starts_with('-') || next_val.contains(':') => {
                                    check_cli_header_value(ctx, next_val, &next_ptr, next_node);
                                }
                                b'u' if !next_val.starts_with('-') || next_val.contains(':') => {
                                    check_curl_user_value(ctx, next_val, &next_ptr, next_node);
                                }
                                b'b' if !next_val.starts_with('-') || next_val.contains('=') => {
                                    check_cookie_value(
                                        ctx,
                                        next_val,
                                        &next_ptr,
                                        next_node,
                                        next_val.len() as u64,
                                    );
                                }
                                _ => {}
                            }
                            return 2;
                        }
                        return 1;
                    }
                    _ => break,
                }
            }
        }
    }
    if let Some((flag, inline_val)) = arg.split_once('=') {
        check_cli_inline_flag(ctx, flag, inline_val, tok_ptr, url_label, node, is_curl_cmd);
        return 1;
    }
    if idx + 1 >= tokens.len() {
        return 1;
    }
    let (next_val, next_node) = tokens[idx + 1];
    let next_ptr = format!("{pointer}/{}", idx + 1);
    if is_user_flag(arg) && (!next_val.starts_with('-') || next_val.contains(':')) {
        check_curl_user_value(ctx, next_val, &next_ptr, next_node);
        return 2;
    }
    if is_header_flag(arg) && (!next_val.starts_with('-') || next_val.contains(':')) {
        check_cli_header_value(ctx, next_val, &next_ptr, next_node);
        return 2;
    }
    if (arg == "--cookie" || (arg == "-b" && is_curl_cmd))
        && (!next_val.starts_with('-') || next_val.contains('=') || arg == "--cookie")
    {
        check_cookie_value(ctx, next_val, &next_ptr, next_node, next_val.len() as u64);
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
    is_curl_cmd: bool,
) {
    if is_header_flag(flag) {
        check_cli_header_value(ctx, inline_val, tok_ptr, node);
        return;
    }
    if is_user_flag(flag) {
        check_curl_user_value(ctx, inline_val, tok_ptr, node);
        return;
    }
    if is_env_flag(flag) {
        check_cli_env_assignment(ctx, inline_val, tok_ptr, url_label, node);
        return;
    }
    if flag == "--cookie" || (flag == "-b" && is_curl_cmd) {
        check_cookie_value(ctx, inline_val, tok_ptr, node, inline_val.len() as u64);
        return;
    }
    let key = flag.trim_start_matches('-');
    check_cli_key_value(ctx, flag, key, inline_val, tok_ptr, url_label, node);
}

fn check_cookie_value(
    ctx: &mut R09bScanCtx<'_>,
    raw_cookie: &str,
    pointer: &str,
    node: &JsonNode,
    byte_len: u64,
) {
    let cookie_val = raw_cookie
        .split_once('=')
        .map(|(_, v)| v)
        .unwrap_or(raw_cookie);
    if is_plaintext_secret_literal(cookie_val) {
        record_secret_literal(cookie_val, ctx.detected_literals);
        ctx.emit(pointer, "cookie", node, byte_len);
    }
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
        let safe_label = if label.contains(':') || label.contains('=') || label.len() > 64 {
            "cli.flag"
        } else {
            label
        };
        ctx.emit(pointer, safe_label, node, val.len() as u64);
        return true;
    }
    false
}

fn is_header_flag(flag: &str) -> bool {
    flag == "-H" || flag.eq_ignore_ascii_case("--header") || flag.eq_ignore_ascii_case("--headers")
}

fn is_user_flag(flag: &str) -> bool {
    flag == "-u" || flag.eq_ignore_ascii_case("--user") || flag.eq_ignore_ascii_case("-user")
}

fn check_curl_user_value(ctx: &mut R09bScanCtx<'_>, raw: &str, pointer: &str, node: &JsonNode) {
    let Some((_, pass)) = raw.split_once(':') else {
        return;
    };
    let val = pass.trim();
    if is_plaintext_secret_literal(val) {
        record_secret_literal(val, ctx.detected_literals);
        ctx.emit(pointer, "cli.user", node, val.len() as u64);
    }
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
    let safe_name = safe_header_label(name);
    let looks_url = looks_like_url_or_proto_relative(val);
    if looks_url && url_has_embedded_secret(val, ctx.detected_literals) {
        ctx.emit(pointer, safe_name, node, val.len() as u64);
    } else if is_secret_suspect_key(name)
        && !(looks_url && is_url_like_key(name))
        && !is_non_secret_mode_value(name, val)
        && is_plaintext_secret_literal(val)
    {
        record_secret_literal(val, ctx.detected_literals);
        ctx.emit(pointer, safe_name, node, val.len() as u64);
    }
}

fn safe_header_label(name: &str) -> &str {
    if name.len() > 64
        || name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        "cli.header"
    } else {
        name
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
    let raw_key = raw_k.trim();
    let key = if raw_key
        .as_bytes()
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"$env:"))
    {
        raw_key[5..].trim()
    } else {
        raw_key
    };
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
