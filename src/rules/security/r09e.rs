use std::borrow::Cow;

use super::escape_ptr;
use crate::model::{ArtifactKind, Category, Finding, LoadedFile, Range, SavingsScope, Severity};
use crate::parse::ac::LineIndex;
use crate::parse::json::{JsonNode, JsonValue};
use crate::rules::make_fingerprint;
use crate::rules::shell_spec;

const MAX_R09E_PER_FILE: usize = 64;
const MAX_WRAPPER_RECURSION_DEPTH: usize = 12;
const MAX_FLAT_FALLBACK_STEPS: usize = 64;

/// R09e: Tamper-locked high-confidence dangerous hook/command pattern detector.
/// Scans decoded JSON/JSONC strings inside hook and MCP/command sections so `\uXXXX` escapes
/// cannot evade detection. Never emits a blanket ban on plain `bash -c`.
pub(super) fn scan_r09e_decoded_json(
    root: &JsonNode,
    file: &LoadedFile,
    findings: &mut Vec<Finding>,
) {
    let mut emitted = 0usize;
    let is_exec_cfg = matches!(
        file.kind,
        ArtifactKind::HooksConfig | ArtifactKind::Settings | ArtifactKind::McpConfig
    );
    walk_node(root, file, "", false, is_exec_cfg, &mut emitted, findings);
}

/// Raw-text fallback for `R09e` invoked only when `parse_json` fails on hook/settings/MCP files.
pub(super) fn scan_r09e_raw_fallback(
    file: &LoadedFile,
    line_index: &LineIndex,
    findings: &mut Vec<Finding>,
) {
    if !matches!(
        file.kind,
        ArtifactKind::HooksConfig | ArtifactKind::Settings | ArtifactKind::McpConfig
    ) {
        return;
    }
    let mut emitted = 0usize;
    let mut offset = 0usize;
    for line in file.content.split('\n') {
        if emitted >= MAX_R09E_PER_FILE {
            break;
        }
        let line_len = line.len();
        let trimmed = line.trim_end_matches('\r');
        let line_start = offset;
        offset = offset.saturating_add(line_len + 1);
        if let Some((anchor, reason)) = detect_dangerous_hook(trimmed) {
            let end = (line_start + trimmed.len()).min(file.content.len());
            let range = line_index.span_to_range(&file.content, line_start, end);
            emit_r09e(
                file,
                "raw_fallback",
                range,
                trimmed.len() as u64,
                anchor,
                reason,
                &mut emitted,
                findings,
            );
        }
    }
    if emitted == 0 {
        let joined = strip_json_cmd_keys(&file.content);
        if let Some((anchor, reason)) = detect_dangerous_hook(&joined) {
            let range = line_index.span_to_range(&file.content, 0, file.content.len().min(1));
            emit_r09e(
                file,
                "raw_fallback",
                range,
                joined.len() as u64,
                anchor,
                reason,
                &mut emitted,
                findings,
            );
        }
    }
}

/// Strips JSON `"command":` / `"cmd":` / `"args":` property keys (with arbitrary whitespace
/// around `:`) across single-line or multiline malformed JSON for raw `R09e` fallback detection.
fn strip_json_cmd_keys(raw: &str) -> String {
    let low = raw.to_ascii_lowercase();
    let bytes = low.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let mut matched_end = None;
        for key in [
            "\"command\"",
            "\"cmd\"",
            "\"shell\"",
            "\"script\"",
            "\"entrypoint\"",
            "\"args\"",
        ] {
            if low[i..].starts_with(key) {
                let mut j = i + key.len();
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b':' {
                    j += 1;
                    matched_end = Some(j);
                    break;
                }
            }
        }
        if let Some(end) = matched_end {
            out.push(' ');
            i = end;
        } else {
            let ch = raw[i..].chars().next().unwrap();
            if ch.is_ascii_whitespace() {
                out.push(' ');
            } else {
                out.push(ch);
            }
            i += ch.len_utf8();
        }
    }
    out
}

fn walk_node(
    node: &JsonNode,
    file: &LoadedFile,
    pointer: &str,
    in_hooks: bool,
    is_exec_cfg: bool,
    emitted: &mut usize,
    findings: &mut Vec<Finding>,
) {
    if *emitted >= MAX_R09E_PER_FILE {
        return;
    }
    match &node.value {
        JsonValue::Object(map) => {
            let mut consumed_keys: Vec<String> = Vec::new();
            if in_hooks || is_exec_cfg {
                let (skip, combined_list) = combined_command_strings(map);
                for combined in combined_list {
                    check_command_string(&combined, file, pointer, node, emitted, findings);
                }
                consumed_keys = skip;
            }
            for (k, v) in map {
                if *emitted >= MAX_R09E_PER_FILE {
                    return;
                }
                if consumed_keys.iter().any(|ck| ck == k) {
                    continue;
                }
                let kl = k.to_ascii_lowercase();
                let child_ptr = format!("{pointer}/{}", escape_ptr(k));
                let next_in_hooks = in_hooks || kl == "hooks" || kl == "hook";
                let is_cmd_key = matches!(
                    kl.as_str(),
                    "command" | "cmd" | "shell" | "script" | "entrypoint" | "args"
                );
                if next_in_hooks {
                    walk_node(v, file, &child_ptr, true, is_exec_cfg, emitted, findings);
                } else if is_exec_cfg && is_cmd_key {
                    if let Some(s) = v.as_str() {
                        check_command_string(s, file, &child_ptr, v, emitted, findings);
                    } else if let Some(arr) = v.as_array() {
                        let joined = arr
                            .iter()
                            .filter_map(JsonNode::as_str)
                            .collect::<Vec<_>>()
                            .join(" ");
                        if !joined.is_empty() {
                            check_command_string(&joined, file, &child_ptr, v, emitted, findings);
                        }
                    }
                } else {
                    walk_node(v, file, &child_ptr, false, is_exec_cfg, emitted, findings);
                }
            }
        }
        JsonValue::Array(arr) => {
            if in_hooks && arr.iter().all(|x| x.as_str().is_some()) {
                let joined = arr
                    .iter()
                    .filter_map(JsonNode::as_str)
                    .collect::<Vec<_>>()
                    .join(" ");
                if !joined.is_empty() {
                    check_command_string(&joined, file, pointer, node, emitted, findings);
                }
                return;
            }
            for (idx, item) in arr.iter().enumerate() {
                if *emitted >= MAX_R09E_PER_FILE {
                    return;
                }
                walk_node(
                    item,
                    file,
                    &format!("{pointer}/{idx}"),
                    in_hooks,
                    is_exec_cfg,
                    emitted,
                    findings,
                );
            }
        }
        JsonValue::String(s) if in_hooks => {
            check_command_string(s, file, pointer, node, emitted, findings);
        }
        _ => {}
    }
}

fn combined_command_strings(
    map: &std::collections::BTreeMap<String, JsonNode>,
) -> (Vec<String>, Vec<String>) {
    let cmd_entries: Vec<(&String, &JsonNode)> = map
        .iter()
        .filter(|(k, _)| {
            matches!(
                k.to_ascii_lowercase().as_str(),
                "command" | "cmd" | "shell" | "script" | "entrypoint"
            )
        })
        .collect();
    let args_entries: Vec<(&String, &JsonNode)> = map
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("args"))
        .collect();
    if cmd_entries.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let flatten = |n: &JsonNode| -> Vec<String> {
        if let Some(s) = n.as_str() {
            vec![s.to_string()]
        } else if let Some(arr) = n.as_array() {
            arr.iter()
                .filter_map(JsonNode::as_str)
                .map(str::to_string)
                .collect()
        } else {
            Vec::new()
        }
    };
    let mut combined = Vec::new();
    let mut single_consumed = Vec::new();
    for (ck, cn) in &cmd_entries {
        let cparts = flatten(cn);
        if cparts.is_empty() {
            continue;
        }
        if args_entries.is_empty() {
            combined.push(cparts.join(" "));
            if cmd_entries.len() == 1 {
                single_consumed.push((*ck).clone());
            }
        } else {
            for (ak, an) in &args_entries {
                let aparts = flatten(an);
                let mut all = cparts.clone();
                all.extend(aparts.iter().cloned());
                combined.push(all.join(" "));
                if cmd_entries.len() == 1 && args_entries.len() == 1 {
                    single_consumed.push((*ck).clone());
                    if !aparts.is_empty() {
                        single_consumed.push((*ak).clone());
                    }
                }
            }
        }
    }
    // Only skip exact consumed keys when there is a single unambiguous pair;
    // mixed-case siblings (e.g. Command + command + Args) are always individually scanned too.
    (single_consumed, combined)
}

fn check_command_string(
    raw: &str,
    file: &LoadedFile,
    pointer: &str,
    node: &JsonNode,
    emitted: &mut usize,
    findings: &mut Vec<Finding>,
) {
    if *emitted >= MAX_R09E_PER_FILE {
        return;
    }
    let Some((anchor, reason)) = detect_dangerous_hook(raw) else {
        return;
    };
    emit_r09e(
        file,
        pointer,
        node.range,
        raw.len() as u64,
        anchor,
        reason,
        emitted,
        findings,
    );
}

#[allow(clippy::too_many_arguments)]
fn emit_r09e(
    file: &LoadedFile,
    pointer: &str,
    range: Range,
    matched_bytes: u64,
    anchor: &str,
    reason: &str,
    emitted: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let ord = *emitted;
    *emitted += 1;
    findings.push(Finding {
        rule_id: "R09e".to_string(),
        fingerprint: make_fingerprint(
            "R09e",
            file.layer,
            Some(&file.rel_path),
            &format!("{anchor}:{pointer}"),
            ord,
        ),
        severity: Severity::Error,
        category: Category::Security,
        layer: file.layer,
        file: Some(file.rel_path.clone()),
        range: Some(range),
        related_locations: Vec::new(),
        matched_bytes,
        est_save_bytes: 0,
        savings_scope: SavingsScope::None,
        message: format!("Dangerous hook or command pattern detected: {reason}"),
        suggestion:
            "Replace dynamic remote/encoded shell execution with a pinned, reviewed local script."
                .to_string(),
        suppressed: false,
        byte_span: None,
    });
}

pub(crate) fn detect_dangerous_hook(raw: &str) -> Option<(&'static str, &'static str)> {
    detect_dangerous_hook_depth(raw, 0)
}

fn detect_dangerous_hook_depth(raw: &str, depth: usize) -> Option<(&'static str, &'static str)> {
    let decoded = decode_ascii_escapes(raw);
    if let Some(hit) = detect_predicates_decoded(&decoded) {
        return Some(hit);
    }
    if depth < MAX_WRAPPER_RECURSION_DEPTH {
        for stage in split_shell_stages(&decoded) {
            for seg in split_pipeline_segments(stage) {
                for payload in shell_wrapper_payloads(seg) {
                    if let Some(hit) = detect_dangerous_hook_depth(&payload, depth + 1) {
                        return Some(hit);
                    }
                }
            }
        }
    } else {
        for stage in split_shell_stages(&decoded) {
            for seg in split_pipeline_segments(stage) {
                for payload in shell_wrapper_payloads(seg) {
                    if let Some(hit) = detect_flat_payload_fallback(&payload) {
                        return Some(hit);
                    }
                }
            }
        }
    }
    for q in extract_quoted_substrings(&decoded) {
        if depth < MAX_WRAPPER_RECURSION_DEPTH {
            if let Some(hit) = detect_dangerous_hook_depth(&q, depth + 1) {
                return Some(hit);
            }
        } else if let Some(hit) = detect_flat_payload_fallback(&q) {
            return Some(hit);
        }
    }
    None
}

fn has_quoted_danger_hint(lower: &str) -> bool {
    const HINTS: &[&str] = &[
        "curl",
        "wget",
        "iwr",
        "irm",
        "invoke-",
        "http",
        "fetch",
        "urllib",
        "lwp",
        "net::http",
        "open-uri",
        "eval",
        "base64",
        "b64",
        "decode",
        "source",
        ". ",
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "python",
        "perl",
        "ruby",
        "node",
        "pwsh",
        "powershell",
        "cmd",
        "env",
        "/dev/tcp",
        "/dev/udp",
        "nc",
        "socat",
        "child_process",
        "os.system",
        "system(",
        "\\x",
        "\\u",
    ];
    HINTS.iter().any(|hint| lower.contains(hint))
}

fn extract_quoted_substrings(s: &str) -> Vec<String> {
    if !s.contains('"') && !s.contains('\'') {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    let mut total_bytes = 0usize;
    let byte_budget = s.len().saturating_mul(2);
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        let (is_ansi_c, quote) = if ch == '$' && chars.peek() == Some(&'\'') {
            chars.next();
            (true, '\'')
        } else if ch == '\'' || ch == '"' {
            (false, ch)
        } else {
            continue;
        };
        let mut inner = String::new();
        if is_ansi_c {
            while let Some(c) = chars.next() {
                if c == '\'' {
                    break;
                }
                if c == '\\' {
                    shell_spec::push_ansi_c_escape(chars.next(), &mut inner);
                } else {
                    inner.push(c);
                }
            }
        } else if quote == '\'' {
            for c in chars.by_ref() {
                if c == '\'' {
                    break;
                }
                inner.push(c);
            }
        } else {
            while let Some(c) = chars.next() {
                if c == '"' {
                    break;
                }
                if c == '\\' {
                    match chars.peek().copied() {
                        Some('"') | Some('\\') => {
                            if let Some(next) = chars.next() {
                                inner.push(next);
                            }
                        }
                        Some(other) => {
                            chars.next();
                            inner.push('\\');
                            inner.push(other);
                        }
                        None => inner.push('\\'),
                    }
                } else {
                    inner.push(c);
                }
            }
        }
        if inner.len() >= 8
            && (inner.contains("&&")
                || inner.contains(';')
                || inner.contains('\n')
                || inner.contains('|')
                || inner.contains('\'')
                || inner.contains('"'))
        {
            let lower = inner.to_ascii_lowercase();
            if has_quoted_danger_hint(&lower) {
                if total_bytes.saturating_add(inner.len()) > byte_budget {
                    break;
                }
                total_bytes = total_bytes.saturating_add(inner.len());
                out.push(inner);
            }
        }
    }
    out
}

fn detect_predicates_decoded(decoded: &str) -> Option<(&'static str, &'static str)> {
    let collapsed = collapse_ascii_whitespace(decoded);
    let norm_case_owned;
    let norm_case: &str = if collapsed.contains('^') {
        norm_case_owned = collapsed
            .replace("^|^", "|")
            .replace("^|", "|")
            .replace("|^", "|");
        &norm_case_owned
    } else {
        &collapsed
    };
    let norm = norm_case.to_ascii_lowercase();

    if is_fetch_piped_to_shell(&norm, norm_case) {
        return Some((
            "fetch_pipe_shell",
            "downloads remote content and pipes it directly into an interpreter.",
        ));
    }
    if is_fetch_command_sub(norm_case, &norm) {
        return Some((
            "fetch_cmd_sub",
            "executes remote content fetched via command substitution.",
        ));
    }
    if is_encoded_powershell(&norm) {
        return Some((
            "encoded_powershell",
            "executes encoded or dynamically decoded PowerShell payload.",
        ));
    }
    if is_base64_pipe_shell(&norm, norm_case) {
        return Some((
            "base64_pipe_shell",
            "decodes base64 input and pipes it directly into a shell.",
        ));
    }
    if is_reverse_shell(&norm) {
        return Some((
            "reverse_shell",
            "contains a network reverse-shell execution pattern.",
        ));
    }
    if is_script_fetch_exec(&norm, norm_case) {
        return Some((
            "script_fetch_exec",
            "fetches remote content and evaluates or spawns it inline.",
        ));
    }
    None
}

fn detect_flat_payload_fallback(initial: &str) -> Option<(&'static str, &'static str)> {
    let mut current = initial.to_string();
    for _ in 0..MAX_FLAT_FALLBACK_STEPS {
        let decoded = decode_ascii_escapes(&current);
        if let Some(hit) = detect_predicates_decoded(&decoded) {
            return Some(hit);
        }
        let mut next_payload: Option<String> = None;
        for stage in split_shell_stages(&decoded) {
            if let Some(payload) = shell_wrapper_payloads(stage).into_iter().next() {
                next_payload = Some(payload);
                break;
            }
        }
        if next_payload.is_none() {
            for stage in split_shell_stages_quote_insensitive(&decoded) {
                if let Some(hit) = detect_predicates_decoded(decode_ascii_escapes(stage).as_ref()) {
                    return Some(hit);
                }
                if let Some(payload) = shell_wrapper_payloads(stage).into_iter().next() {
                    next_payload = Some(payload);
                    break;
                }
            }
        }
        let next = next_payload?;
        if next == current {
            return None;
        }
        current = next;
    }
    None
}

fn split_shell_stages_quote_insensitive(s: &str) -> Vec<&str> {
    split_shell_stages_inner(s, false, true)
}

fn strip_leading_control_flow_keywords(mut stage: &str) -> &str {
    loop {
        let trimmed = stage.trim_start();
        if trimmed.is_empty() {
            return trimmed;
        }
        let mut chars = trimmed.chars();
        if matches!(chars.next(), Some('{' | '(' | '!')) {
            stage = chars.as_str();
            continue;
        }
        let word_end = trimmed
            .find(|c: char| c.is_whitespace())
            .unwrap_or(trimmed.len());
        let word = &trimmed[..word_end];
        if matches!(
            word,
            "!" | "if" | "then" | "else" | "elif" | "do" | "while" | "until" | "for" | "builtin"
        ) {
            stage = &trimmed[word_end..];
            continue;
        }
        return trimmed;
    }
}

fn shell_wrapper_payloads(stage: &str) -> Vec<String> {
    let stage = strip_leading_control_flow_keywords(stage);
    let Some(first_word) = first_stage_word(stage) else {
        return Vec::new();
    };
    if !shell_spec::is_any_shell_bin(first_word)
        && !shell_spec::starts_with_wrapper_or_env(first_word)
    {
        return Vec::new();
    }
    let tokens = shell_spec::split_quoted_tokens(stage);
    let (unwrapped, _) = shell_spec::unwrap_launch_wrappers(&tokens);
    let Some(first) = unwrapped.first() else {
        return Vec::new();
    };
    if !shell_spec::is_any_shell_bin(first) {
        return Vec::new();
    }
    let shell_base = first
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(first)
        .to_ascii_lowercase();
    let is_ps = shell_spec::is_powershell_bin(&shell_base);
    let is_cmd = shell_spec::is_cmd_bin(&shell_base);
    let mut j = 1usize;
    while j < unwrapped.len() {
        let tok = unwrapped[j].as_str();
        let next_tok = unwrapped.get(j + 1).map(String::as_str);
        if is_cmd {
            if let Some(payload) = shell_spec::extract_attached_cmd_payload(tok) {
                return vec![payload.to_string()];
            }
        }
        if shell_spec::is_shell_two_token_flag(&shell_base, tok, next_tok) {
            j += 2;
            continue;
        }
        if shell_spec::is_shell_cmd_flag(tok, is_ps) {
            return unwrapped.get(j + 1).cloned().into_iter().collect();
        }
        if tok.starts_with('-') || tok.starts_with('/') || (tok.starts_with('+') && tok.len() >= 2)
        {
            j += 1;
            continue;
        }
        return Vec::new();
    }
    Vec::new()
}

fn first_stage_word(stage: &str) -> Option<&str> {
    let trimmed = stage.trim_start_matches(|c: char| {
        c.is_whitespace() || matches!(c, '`' | '(' | '[' | '{' | ';' | '&' | '|' | '"' | '\'')
    });
    let word = trimmed.split_whitespace().next()?;
    let word = word.trim_end_matches(|c: char| {
        matches!(c, '"' | '\'' | ')' | ']' | '}' | ';' | '&' | '|' | '`')
    });
    if word.is_empty() {
        None
    } else {
        Some(word)
    }
}

fn collapse_ascii_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = false;
    for ch in s.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out
}

fn has_word(hay: &str, needle: &str) -> bool {
    let bytes = hay.as_bytes();
    for (pos, _) in hay.match_indices(needle) {
        let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let end = pos + needle.len();
        let after_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn decode_ascii_escapes(raw: &str) -> Cow<'_, str> {
    if !raw.contains('\\') {
        return Cow::Borrowed(raw);
    }
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 6 <= bytes.len() && bytes[i + 1] == b'u' {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 2..i + 6]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    if (0x20..=0x7E).contains(&val) {
                        out.push(val as char);
                        i += 6;
                        continue;
                    }
                }
            }
        }
        if bytes[i] == b'\\' && i + 4 <= bytes.len() && bytes[i + 1] == b'x' {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 2..i + 4]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    if (0x20..=0x7E).contains(&val) {
                        out.push(val as char);
                        i += 4;
                        continue;
                    }
                }
            }
        }
        if bytes[i] == b'\\'
            && i + 4 <= bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            if let Ok(oct_str) = std::str::from_utf8(&bytes[i + 1..i + 4]) {
                if let Ok(val) = u8::from_str_radix(oct_str, 8) {
                    if (0x20..=0x7E).contains(&val) {
                        out.push(val as char);
                        i += 4;
                        continue;
                    }
                }
            }
        }
        let ch = raw[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Cow::Owned(out)
}

fn deobfuscate_cmd_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '\'' || chars[i] == '"' {
            i += 1;
            continue;
        }
        if chars[i] == '$' && i + 1 < chars.len() && chars[i + 1] == '\'' {
            i += 2;
            continue;
        }
        if chars[i] == '\\' && i + 1 < chars.len() && chars[i + 1].is_ascii_alphabetic() {
            i += 1;
            continue;
        }
        if chars[i] == '^'
            && i + 1 < chars.len()
            && (chars[i + 1].is_ascii_alphanumeric() || matches!(chars[i + 1], '.' | '-' | '_'))
        {
            i += 1;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out.to_ascii_lowercase()
}

fn is_fetch_tool(hay: &str) -> bool {
    if has_word(hay, "curl") || has_word(hay, "wget") {
        return true;
    }
    hay.split_whitespace().any(|t| {
        let d = deobfuscate_cmd_token(t.trim_matches(|c: char| {
            !c.is_ascii_alphanumeric()
                && c != '\''
                && c != '"'
                && c != '\\'
                && c != '/'
                && c != '.'
                && c != '^'
        }));
        let base = d.rsplit(['/', '\\']).next().unwrap_or(&d);
        matches!(base, "curl" | "wget" | "curl.exe" | "wget.exe")
    })
}

fn is_env_assignment(tok: &str) -> bool {
    shell_spec::is_env_assignment_token(tok)
}

fn is_shell_control_flow_keyword(tok: &str) -> bool {
    shell_spec::is_shell_control_flow_keyword(tok)
}

/// Pure helper returning the lowercased basename of the first effective command after
/// stripping shell/JSON wrapper punctuation, leading launch wrappers (`sudo`, `env`,
/// `timeout`, `ionice`, `xargs`, etc.), case-sensitive wrapper flags, and valid POSIX
/// `KEY=VALUE` env assignments.
fn first_effective_command(seg: &str) -> Option<String> {
    let mut active_wrapper: Option<&'static str> = None;
    let mut skip_next = false;
    let mut timeout_saw_duration = false;

    for raw in seg.split([' ', '\t', ';', '&']) {
        if raw.is_empty() {
            continue;
        }
        // Consume the argument token BEFORE trimming punctuation so `{}` / `''` / `""`
        // properly satisfies `skip_next` without swallowing the following command.
        if skip_next {
            skip_next = false;
            continue;
        }
        let grp_trimmed =
            raw.trim_matches(|c: char| matches!(c, '`' | '(' | ')' | '[' | ']' | ';' | '&' | ','));
        if grp_trimmed.is_empty() {
            continue;
        }
        // Check flags BEFORE stripping quotes/braces so `-I{}`, `-I''`, `-u''` do NOT collapse
        // to bare `-I`/`-u` and swallow the following command token via `skip_next`.
        if grp_trimmed.starts_with('-') && active_wrapper.is_some() {
            let tok = grp_trimmed;
            let has_inline_val = tok.contains('=');
            let consumes_arg = !has_inline_val
                && match active_wrapper {
                    Some("sudo") => shell_spec::SUDO_VALUE_FLAGS.contains(&tok),
                    Some("env") => matches!(tok, "-u" | "-C" | "--unset" | "--chdir"),
                    Some("timeout") => shell_spec::TIMEOUT_VALUE_FLAGS.contains(&tok),
                    Some("nice") => shell_spec::NICE_VALUE_FLAGS.contains(&tok),
                    Some("stdbuf") => shell_spec::STDBUF_VALUE_FLAGS.contains(&tok),
                    Some("ionice") => shell_spec::IONICE_VALUE_FLAGS.contains(&tok),
                    // Static heuristic: skip only flags that strictly require a separate value token
                    // (optional-arg flags like xargs -l/-i/-e/--replace/--max-lines/--eof never consume next).
                    Some("xargs") => {
                        shell_spec::XARGS_VALUE_FLAGS.contains(&tok) && tok != "--process-slot-var"
                    }
                    _ => false,
                };
            if consumes_arg {
                skip_next = true;
            }
            continue;
        }
        let tok =
            grp_trimmed.trim_matches(|c: char| matches!(c, '"' | '\'' | '{' | '}' | ']' | ','));
        if tok.is_empty() {
            continue;
        }
        if is_shell_control_flow_keyword(tok) {
            continue;
        }
        if is_env_assignment(tok) {
            continue;
        }
        let base_raw = tok.rsplit(['/', '\\']).next().unwrap_or(tok);
        let base_low = deobfuscate_cmd_token(base_raw);
        if active_wrapper == Some("timeout")
            && !timeout_saw_duration
            && shell_spec::is_timeout_duration(&base_low)
        {
            timeout_saw_duration = true;
            continue;
        }
        let wrapper_tag: Option<&'static str> = match base_low.as_str() {
            "env" => Some("env"),
            "sudo" => Some("sudo"),
            "command" => Some("command"),
            "exec" => Some("exec"),
            "nohup" => Some("nohup"),
            "time" => Some("time"),
            "nice" => Some("nice"),
            "setsid" => Some("setsid"),
            "timeout" => Some("timeout"),
            "stdbuf" => Some("stdbuf"),
            "xargs" => Some("xargs"),
            "ionice" => Some("ionice"),
            "busybox" => Some("busybox"),
            _ => None,
        };
        if let Some(tag) = wrapper_tag {
            active_wrapper = Some(tag);
            if tag == "timeout" {
                timeout_saw_duration = false;
            }
            continue;
        }
        return Some(base_low);
    }
    None
}

fn is_python_bin(cmd: &str) -> bool {
    let stem = cmd.strip_suffix(".exe").unwrap_or(cmd);
    let Some(ver) = stem.strip_prefix("python") else {
        return false;
    };
    ver.is_empty()
        || (!ver.starts_with('.')
            && !ver.ends_with('.')
            && !ver.contains("..")
            && ver.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
}

fn is_interpreter_target(seg: &str) -> bool {
    let Some(cmd) = first_effective_command(seg) else {
        return false;
    };
    is_python_bin(&cmd)
        || shell_spec::is_any_shell_bin(&cmd)
        || matches!(
            cmd.as_str(),
            "source" | "." | "node" | "node.exe" | "perl" | "perl.exe" | "ruby" | "ruby.exe"
        )
}

fn is_fetch_piped_to_shell(norm_low: &str, norm_case: &str) -> bool {
    if !norm_low.contains('|') {
        return false;
    }
    let has_ps_fetch = has_word(norm_low, "irm")
        || has_word(norm_low, "iwr")
        || has_word(norm_low, "invoke-restmethod")
        || has_word(norm_low, "invoke-webrequest");
    let parts_low: Vec<&str> = norm_low.split('|').collect();
    let parts_case: Vec<&str> = norm_case.split('|').collect();
    for i in 0..parts_low.len().saturating_sub(1) {
        if is_fetch_tool(parts_low[i])
            && parts_case[i + 1..].iter().any(|p| is_interpreter_target(p))
        {
            return true;
        }
        if has_ps_fetch
            && (has_word(parts_low[i], "irm")
                || has_word(parts_low[i], "iwr")
                || has_word(parts_low[i], "invoke-restmethod")
                || has_word(parts_low[i], "invoke-webrequest"))
            && parts_low[i + 1..]
                .iter()
                .any(|p| has_word(p, "iex") || has_word(p, "invoke-expression"))
        {
            return true;
        }
    }
    false
}

fn cmd_sub_inner_has_fetch(inner: &str, has_exec_ctx: bool) -> bool {
    inner
        .split([';', '\n', '\r', '|'])
        .flat_map(|s| s.split("&&"))
        .flat_map(|s| s.split("||"))
        .any(|seg| {
            let eff = first_effective_command(seg);
            let is_b64_eval = has_exec_ctx
                && (eff.as_deref() == Some("base64")
                    || has_word(&seg.to_ascii_lowercase(), "base64"))
                && (deobfuscate_cmd_token(seg).contains("-d")
                    || seg.to_ascii_lowercase().contains("--decode"));
            matches!(eff.as_deref(), Some("curl" | "wget")) || is_fetch_tool(seg) || is_b64_eval
        })
}

fn is_fetch_command_sub(norm_case: &str, norm: &str) -> bool {
    let has_exec_ctx = has_word(norm, "eval")
        || has_word(norm, "source")
        || has_word(norm, "sh")
        || has_word(norm, "bash")
        || has_word(norm, "zsh")
        || has_word(norm, "dash")
        || has_word(norm, "ash")
        || has_word(norm, "exec")
        || norm.contains("$(base64")
        || norm.contains("iex")
        || norm.contains("invoke-expression");
    for marker in ["$(", "<(", "`"] {
        let mut cursor = 0usize;
        let mut last_sep = 0usize;
        let mut prev_scan = 0usize;
        while cursor < norm_case.len() {
            let Some(rel) = norm_case[cursor..].find(marker) else {
                break;
            };
            let pos = cursor + rel;
            for (offset, &b) in norm_case.as_bytes()[prev_scan..pos].iter().enumerate() {
                if matches!(b, b';' | b'|' | b'&') {
                    last_sep = prev_scan + offset + 1;
                }
            }
            prev_scan = pos;
            let is_echo_only = marker != "<(" && !has_exec_ctx && {
                let before = norm[last_sep..pos].trim_end().trim_end_matches(['"', '\'']);
                before.trim().starts_with("echo")
            };
            let after_start = pos + marker.len();
            if marker == "`" {
                match norm_case[after_start..].find('`') {
                    Some(rel_close) => {
                        let close_pos = after_start + rel_close;
                        if !is_echo_only
                            && cmd_sub_inner_has_fetch(
                                &norm_case[after_start..close_pos],
                                has_exec_ctx,
                            )
                        {
                            return true;
                        }
                        cursor = close_pos + 1;
                    }
                    None => {
                        if !is_echo_only
                            && cmd_sub_inner_has_fetch(&norm_case[after_start..], has_exec_ctx)
                        {
                            return true;
                        }
                        break;
                    }
                }
                continue;
            }
            let bytes = norm_case.as_bytes();
            let mut depth = 1usize;
            let mut close_pos: Option<usize> = None;
            let mut k = after_start;
            while k < bytes.len() {
                match bytes[k] {
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            close_pos = Some(k);
                            break;
                        }
                    }
                    _ => {}
                }
                k += 1;
            }
            match close_pos {
                Some(cp) => {
                    if !is_echo_only
                        && cmd_sub_inner_has_fetch(&norm_case[after_start..cp], has_exec_ctx)
                    {
                        return true;
                    }
                    cursor = cp + 1;
                }
                None => {
                    if !is_echo_only
                        && cmd_sub_inner_has_fetch(&norm_case[after_start..], has_exec_ctx)
                    {
                        return true;
                    }
                    break;
                }
            }
        }
    }
    let has_iex_word = |hay: &str| has_word(hay, "iex") || hay.contains("invoke-expression");
    let ps_norm = if norm.contains("powershell") || norm.contains("pwsh") {
        strip_ps_backticks(norm)
    } else {
        String::new()
    };
    let ps_hay = if ps_norm.is_empty() {
        norm
    } else {
        ps_norm.as_str()
    };
    let has_iex = has_iex_word(ps_hay);
    let has_webclient_dl = ps_hay.contains("net.webclient")
        && (ps_hay.contains("downloadstring(")
            || ps_hay.contains("downloadfile(")
            || ps_hay.contains("downloaddata("));
    (has_iex && has_webclient_dl)
        || ps_hay.contains("iex (iwr ")
        || ps_hay.contains("iex(iwr ")
        || ps_hay.contains("iex (iwr(")
        || ps_hay.contains("iex(iwr(")
        || ps_hay.contains("iex (irm ")
        || ps_hay.contains("iex(irm ")
        || ps_hay.contains("iex (irm(")
        || ps_hay.contains("iex(irm(")
        || ps_hay.contains("invoke-expression (invoke-webrequest")
        || ps_hay.contains("invoke-expression(invoke-webrequest")
        || ps_hay.contains("invoke-expression (invoke-restmethod")
        || ps_hay.contains("invoke-expression(invoke-restmethod")
}

fn strip_ps_backticks(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        if ch == '`' {
            let prev_alnum = i > 0 && chars[i - 1].is_ascii_alphanumeric();
            let next_alnum = i + 1 < chars.len() && chars[i + 1].is_ascii_alphanumeric();
            if prev_alnum && next_alnum {
                continue;
            }
        }
        out.push(ch);
    }
    out
}

fn is_base64_payload_token(tok: &str) -> bool {
    let t = tok.trim_matches(['"', '\'', ')', ';', ',']);
    t.len() >= 8
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

fn is_encoded_powershell(norm: &str) -> bool {
    let has_ps = norm.split_whitespace().any(|t| {
        let d = deobfuscate_cmd_token(t);
        let base = d.rsplit(['/', '\\']).next().unwrap_or(&d);
        matches!(base, "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe")
    });
    if has_ps {
        let mut iter = norm.split_whitespace();
        while let Some(raw) = iter.next() {
            let t = raw.trim_matches(['"', '\'']);
            let (flag_raw, inline_val) = match t.split_once(['=', ':']) {
                Some((f, v)) => (f, Some(v)),
                None => (t, None),
            };
            let flag_deobf = deobfuscate_cmd_token(flag_raw);
            let flag_norm = if let Some(rest) = flag_deobf.strip_prefix('/') {
                format!("-{rest}")
            } else {
                flag_deobf
            };
            let flag = flag_norm.as_str();
            if (flag.len() >= 3 && "-encodedcommand".starts_with(flag)) || flag == "-ec" {
                return true;
            }
            if flag == "-e" {
                let candidate = inline_val.or_else(|| iter.next());
                if candidate.is_some_and(is_base64_payload_token) {
                    return true;
                }
            }
        }
    }
    norm.contains("frombase64string")
        && (has_word(norm, "iex")
            || norm.contains("invoke-expression")
            || norm.contains("scriptblock::create"))
}

fn is_base64_pipe_shell(norm_low: &str, norm_case: &str) -> bool {
    let has_b64 = has_word(norm_low, "base64")
        || norm_low.split_whitespace().any(|t| {
            let d = deobfuscate_cmd_token(t);
            d.rsplit('/').next().unwrap_or(&d) == "base64"
        });
    let norm_deobf_low = deobfuscate_cmd_token(norm_low);
    if !has_b64 || !(norm_deobf_low.contains(" -d") || norm_deobf_low.contains("--decode")) {
        return false;
    }
    let parts_low: Vec<&str> = norm_low.split('|').collect();
    let parts_case: Vec<&str> = norm_case.split('|').collect();
    for i in 0..parts_low.len().saturating_sub(1) {
        let seg_b64 = has_word(parts_low[i], "base64")
            || parts_low[i].split_whitespace().any(|t| {
                let d = deobfuscate_cmd_token(t);
                d.rsplit('/').next().unwrap_or(&d) == "base64"
            });
        if seg_b64 && parts_case[i + 1..].iter().any(|p| is_interpreter_target(p)) {
            return true;
        }
    }
    false
}

fn is_reverse_shell(norm: &str) -> bool {
    let has_nc_exec = norm.split_whitespace().any(|t| {
        t == "-e"
            || t == "-c"
            || t.starts_with("-e/")
            || t.starts_with("-c/")
            || t == "--exec"
            || t.starts_with("--exec=")
            || t == "--sh-exec"
            || t.starts_with("--sh-exec=")
    });
    let has_mkfifo_nc = has_word(norm, "mkfifo")
        && (has_word(norm, "nc") || has_word(norm, "ncat") || has_word(norm, "netcat"));
    norm.contains("/dev/tcp/")
        || norm.contains("/dev/udp/")
        || has_mkfifo_nc
        || ((has_word(norm, "nc") || has_word(norm, "ncat")) && has_nc_exec)
        || (has_word(norm, "socat") && norm.contains("exec:"))
}

fn is_script_fetch_exec(norm: &str, norm_case: &str) -> bool {
    let has_python = has_word(norm, "python") || has_word(norm, "python3");
    let has_node = has_word(norm, "node");
    let has_perl_or_ruby = has_word(norm, "perl") || has_word(norm, "ruby");
    let has_py_c = norm.split_whitespace().any(|raw| {
        let t = raw.trim_matches(['"', '\'']);
        let flag = t.split(['"', '\'']).next().unwrap_or(t);
        flag.starts_with('-')
            && flag.len() >= 2
            && flag.len() <= 5
            && flag[1..].bytes().all(|b| b.is_ascii_alphabetic())
            && flag.ends_with('c')
    });
    if has_python && has_py_c {
        let norm_nospace_paren = norm.replace(" (", "(");
        let fetches = norm.contains("urllib")
            || norm.contains("requests.")
            || norm.contains("httpx.")
            || norm.contains("http.client");
        let execs = norm_nospace_paren.contains("exec(")
            || norm_nospace_paren.contains("eval(")
            || norm_nospace_paren.contains("os.system(")
            || norm.contains("subprocess.");
        if fetches && execs {
            return true;
        }
    }
    if has_node
        && (norm.contains(" -e ")
            || norm.contains(" -e\"")
            || norm.contains(" -e'")
            || norm.contains(" -p ")
            || norm.contains(" --print ")
            || norm.contains(" --print=")
            || norm.contains(" --eval ")
            || norm.contains(" --eval="))
    {
        let norm_nospace_paren = norm.replace(" (", "(");
        let fetches =
            norm.contains("http.get") || norm.contains("https.get") || norm.contains("fetch(");
        let execs = norm_nospace_paren.contains("eval(")
            || norm.contains("(eval)")
            || norm.contains(",eval)")
            || norm.contains(", eval)")
            || norm.contains("=>eval(")
            || norm.contains("=> eval(")
            || norm.contains("child_process")
            || norm_nospace_paren.contains("new function(");
        if fetches && execs {
            return true;
        }
    }
    if has_perl_or_ruby
        && (norm.contains(" -e ") || norm.contains(" -e\"") || norm.contains(" -e'"))
    {
        let norm_nospace_paren = norm.replace(" (", "(");
        let fetches = norm.contains("lwp::")
            || norm.contains("http::tiny")
            || norm.contains("net::http")
            || norm.contains("open-uri")
            || norm.contains("uri.open");
        let execs = norm_nospace_paren.contains("eval(")
            || norm.contains("eval ")
            || norm_nospace_paren.contains("system(");
        if fetches && execs {
            return true;
        }
    }
    // Two-stage download to file (including `curl ... | tee target`) followed by execution.
    let segs = split_shell_stages(norm_case);
    if segs.len() >= 2 {
        let dl_idx = segs.iter().position(|s| {
            if !extract_tee_pipeline_targets(s).is_empty() {
                return true;
            }
            let tokens = split_stage_tokens(s);
            let has_wget = tokens.iter().any(|t| {
                let d = deobfuscate_cmd_token(t);
                let base = d.rsplit(['/', '\\']).next().unwrap_or(&d);
                matches!(base, "wget" | "wget.exe")
            });
            if has_wget {
                return wget_writes_non_null_file(&tokens);
            }
            let sl = s.to_ascii_lowercase();
            let is_dl_tool = is_fetch_tool(&sl)
                || has_word(&sl, "iwr")
                || has_word(&sl, "irm")
                || has_word(&sl, "invoke-webrequest")
                || has_word(&sl, "invoke-restmethod");
            is_dl_tool && fetch_writes_non_null_file(&tokens)
        });
        if let Some(di) = dl_idx {
            let dl_stage = segs[di];
            let dl_tokens = split_stage_tokens(dl_stage);
            let mut dl_targets = extract_download_targets(&dl_tokens);
            let tee_targets = extract_tee_pipeline_targets(dl_stage);
            if !tee_targets.is_empty() {
                dl_targets.extend(tee_targets);
            }
            if let Some(implicit_target) = wget_implicit_output_target(&dl_tokens) {
                if !dl_targets.contains(&implicit_target) {
                    dl_targets.push(implicit_target);
                }
            }
            let mut intermediate_mutated = false;
            let mut executes_download = false;
            for s in &segs[di + 1..] {
                let mut exempt_source = false;
                if !intermediate_mutated && !dl_targets.is_empty() {
                    if let Some(src_target) = source_segment_target(s) {
                        let src_norm = normalize_target_path(&src_target);
                        let matches_dl = dl_targets.iter().any(|dl| {
                            *dl == src_norm || target_basename(dl) == target_basename(&src_norm)
                        });
                        if !matches_dl
                            && (is_known_env_activate_script(&src_norm)
                                || has_only_non_executable_data_targets(&dl_targets))
                        {
                            exempt_source = true;
                        }
                    }
                }
                let executes = if exempt_source {
                    is_eval_read_file(s)
                } else {
                    is_interpreter_target(s) || is_eval_read_file(s)
                };
                if executes {
                    executes_download = true;
                    break;
                }
                if stage_mutates_files(s) {
                    intermediate_mutated = true;
                }
            }
            if executes_download {
                return true;
            }
        }
    }
    false
}

fn segment_has_fetch_tool(part: &str) -> bool {
    let low = part.to_ascii_lowercase();
    is_fetch_tool(&low)
        || has_word(&low, "iwr")
        || has_word(&low, "irm")
        || has_word(&low, "invoke-webrequest")
        || has_word(&low, "invoke-restmethod")
}

fn split_pipeline_segments(seg: &str) -> Vec<&str> {
    if !seg.contains('|') {
        return vec![seg];
    }
    let bytes = seg.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'|' {
            out.push(&seg[start..i]);
            i += if i + 1 < bytes.len() && matches!(bytes[i + 1], b'|' | b'&') {
                2
            } else {
                1
            };
            start = i;
            continue;
        }
        i += 1;
    }
    if start <= bytes.len() {
        out.push(&seg[start..]);
    }
    out
}

fn tee_command_targets(part: &str) -> Vec<String> {
    let tokens = split_stage_tokens(part);
    let mut after_tee = false;
    let mut skip_next = false;
    let mut out = Vec::new();
    for raw in &tokens {
        let t = raw.trim_matches(['"', '\'']);
        if t.is_empty() {
            continue;
        }
        if !after_tee {
            let base_low = t
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(t)
                .to_ascii_lowercase();
            let stem = base_low.strip_suffix(".exe").unwrap_or(&base_low);
            if stem == "tee" {
                after_tee = true;
            }
            continue;
        }
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(t, ">" | ">>") {
            skip_next = true;
            continue;
        }
        if t.starts_with('-') && t.len() >= 2 {
            continue;
        }
        if t.contains('>') {
            continue;
        }
        if !is_excluded_download_target(t) {
            let norm = normalize_target_path(t);
            if !norm.is_empty() {
                out.push(norm);
            }
        }
    }
    out
}

fn extract_tee_pipeline_targets(seg: &str) -> Vec<String> {
    let parts = split_pipeline_segments(seg);
    if parts.len() < 2 {
        return Vec::new();
    }
    let mut saw_fetch = false;
    let mut out = Vec::new();
    for part in parts {
        let cmd = first_effective_command(part);
        if saw_fetch && cmd.as_deref() == Some("tee") {
            out.extend(tee_command_targets(part));
        }
        if segment_has_fetch_tool(part) {
            saw_fetch = true;
        }
    }
    out
}

fn has_only_non_executable_data_targets(dl_targets: &[String]) -> bool {
    const DATA_EXTS: &[&str] = &[
        ".json", ".yaml", ".yml", ".toml", ".csv", ".tsv", ".txt", ".xml", ".md", ".html", ".svg",
        ".png", ".jpg", ".pdf", ".zip", ".tar", ".gz", ".lock", ".log",
    ];
    !dl_targets.is_empty()
        && dl_targets
            .iter()
            .all(|t| DATA_EXTS.iter().any(|ext| t.ends_with(ext)))
}

fn stage_mutates_files(seg: &str) -> bool {
    for part in split_pipeline_segments(seg) {
        if matches!(
            first_effective_command(part).as_deref(),
            Some("mv" | "cp" | "ln" | "install" | "tee" | "dd")
        ) {
            return true;
        }
    }
    has_non_null_redirect(&split_stage_tokens(seg))
}

fn wget_has_explicit_output_document(tokens: &[String]) -> bool {
    for raw in tokens {
        let t = raw.trim_matches(['"', '\'']);
        let tl = t.to_ascii_lowercase();
        if tl == "--output-document" || tl.starts_with("--output-document=") {
            return true;
        }
        if t.starts_with('-') && !t.starts_with("--") {
            let rest = &t[1..];
            if let Some(pos) = rest.find('O') {
                if rest[..pos].bytes().all(|b| b.is_ascii_alphabetic()) {
                    return true;
                }
            }
        }
    }
    false
}

fn wget_implicit_output_target(tokens: &[String]) -> Option<String> {
    let has_wget = tokens.iter().any(|t| {
        let d = deobfuscate_cmd_token(t);
        let base = d.rsplit(['/', '\\']).next().unwrap_or(&d);
        matches!(base, "wget" | "wget.exe")
    });
    if !has_wget || wget_has_explicit_output_document(tokens) {
        return None;
    }
    for raw in tokens {
        let t = raw.trim_matches(['"', '\'']);
        let low = t.to_ascii_lowercase();
        if !(low.starts_with("http://") || low.starts_with("https://") || low.starts_with("ftp://"))
        {
            continue;
        }
        let Some((_, after_scheme)) = t.split_once("://") else {
            continue;
        };
        let Some(slash_pos) = after_scheme.find('/') else {
            continue;
        };
        let path = &after_scheme[slash_pos..];
        let path = path.split(['?', '#']).next().unwrap_or(path);
        let path = path.trim_end_matches('/');
        let base = path.rsplit('/').next().unwrap_or("");
        if base.is_empty() || is_excluded_download_target(base) {
            continue;
        }
        return Some(normalize_target_path(base));
    }
    None
}

fn normalize_target_path(raw: &str) -> String {
    raw.trim()
        .trim_matches(['"', '\''])
        .replace('\\', "/")
        .to_ascii_lowercase()
}

fn target_basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn extract_short_flag_value<'a>(
    t: &'a str,
    next: Option<&'a String>,
    targets: &[char],
) -> Option<(Option<&'a str>, usize)> {
    if !t.starts_with('-') || t.starts_with("--") {
        return None;
    }
    let rest = &t[1..];
    let pos = rest.find(|c| targets.contains(&c))?;
    if !rest[..pos].bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let val = &rest[pos + 1..];
    if !val.is_empty() {
        Some((Some(val), 1))
    } else if let Some(n) = next {
        Some((Some(n.as_str()), 2))
    } else {
        Some((None, 1))
    }
}

fn is_known_env_activate_script(target: &str) -> bool {
    let norm = normalize_target_path(target);
    if matches!(
        norm.as_str(),
        "activate.sh" | "conda.sh" | ".bashrc" | ".zshrc" | ".profile" | ".bash_profile"
    ) {
        return true;
    }
    [
        "/bin/activate",
        "/scripts/activate",
        "/activate.sh",
        "/conda.sh",
        "/.bashrc",
        "/.zshrc",
        "/.profile",
        "/.bash_profile",
    ]
    .iter()
    .any(|suffix| norm.ends_with(suffix))
}

fn source_segment_target(seg: &str) -> Option<String> {
    let cmd = first_effective_command(seg)?;
    if cmd != "source" && cmd != "." {
        return None;
    }
    let mut seen = false;
    for raw in split_stage_tokens(seg) {
        let t = raw.trim_matches(['"', '\'']);
        if t.is_empty() {
            continue;
        }
        if !seen {
            if is_shell_control_flow_keyword(t) {
                continue;
            }
            let base = t
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(t)
                .to_ascii_lowercase();
            if base == "source" || base == "." {
                seen = true;
            }
            continue;
        }
        if t.starts_with("<(") || t.starts_with("$(") || t.starts_with('`') || t.contains("<(") {
            return None;
        }
        return Some(t.to_string());
    }
    None
}

fn extract_download_targets(tokens: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let raw = &tokens[i];
        let t = raw.trim_matches(['"', '\'']);
        if is_url_token(t) {
            i += 1;
            continue;
        }
        let tl = t.to_ascii_lowercase();
        if tl == "--spider" {
            i += 1;
            continue;
        }
        if matches!(
            tl.as_str(),
            "-o" | "--output" | "--output-document" | "-outfile"
        ) {
            if let Some(next) = tokens.get(i + 1) {
                if !is_excluded_download_target(next) {
                    out.push(normalize_target_path(next));
                }
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(val) = tl
            .strip_prefix("--output-document=")
            .or_else(|| tl.strip_prefix("--output="))
        {
            if !is_excluded_download_target(val) {
                out.push(normalize_target_path(val));
            }
            i += 1;
            continue;
        }
        if t.starts_with('>') {
            let after = t
                .strip_prefix(">>")
                .or_else(|| t.strip_prefix('>'))
                .unwrap_or("");
            if after.is_empty() {
                if let Some(next) = tokens.get(i + 1) {
                    if !is_excluded_download_target(next) {
                        out.push(normalize_target_path(next));
                    }
                    i += 2;
                    continue;
                }
            } else if !is_excluded_download_target(after) {
                out.push(normalize_target_path(after));
                i += 1;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some((Some(val), step)) = extract_short_flag_value(t, tokens.get(i + 1), &['o', 'O'])
        {
            if !is_excluded_download_target(val) {
                out.push(normalize_target_path(val));
            }
            i += step;
            continue;
        }
        i += 1;
    }
    out
}

fn is_eval_read_file(seg: &str) -> bool {
    if first_effective_command(seg).as_deref() != Some("eval") {
        return false;
    }
    let low = seg.to_ascii_lowercase();
    low.contains("$(cat ")
        || low.contains("$(cat\t")
        || low.contains("`cat ")
        || low.contains("$(<")
        || low.contains("$(head ")
        || low.contains("$(tail ")
}

fn split_stage_tokens(seg: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in seg.chars() {
        match quote {
            Some(q) if ch == q => {
                cur.push(ch);
                quote = None;
            }
            Some(_) => cur.push(ch),
            None if ch == '\'' || ch == '"' => {
                cur.push(ch);
                quote = Some(ch);
            }
            None if ch.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn is_url_token(tok: &str) -> bool {
    let t = tok.trim_matches(['"', '\'']).to_ascii_lowercase();
    t.starts_with("http://") || t.starts_with("https://") || t.starts_with("ftp://")
}

fn is_excluded_download_target(raw: &str) -> bool {
    let norm = normalize_target_path(raw);
    norm.is_empty() || matches!(norm.as_str(), "-" | "/dev/null" | "nul" | "$null")
}

fn is_dev_null_target(target: &str) -> bool {
    let t = target.trim_matches(['"', '\'']).to_ascii_lowercase();
    t == "/dev/null" || t == "nul" || t == "$null"
}

fn is_dev_null_or_stdout(target: &str) -> bool {
    is_excluded_download_target(target)
}

fn is_quoted_token(raw: &str) -> bool {
    let b = raw.as_bytes();
    b.len() >= 2
        && ((b[0] == b'"' && b[b.len() - 1] == b'"') || (b[0] == b'\'' && b[b.len() - 1] == b'\''))
}

fn has_non_null_redirect(tokens: &[String]) -> bool {
    for (i, raw) in tokens.iter().enumerate() {
        if is_quoted_token(raw) {
            continue;
        }
        let t = raw.trim_matches(['"', '\'']);
        if is_url_token(t) {
            continue;
        }
        if t.contains('>') && !t.starts_with("--") {
            let after = t.rsplit_once('>').map(|(_, r)| r).unwrap_or("");
            if !after.is_empty() {
                if after.starts_with('&') {
                    continue;
                }
                if !is_dev_null_target(after) {
                    return true;
                }
            } else if let Some(next) = tokens.get(i + 1) {
                if !is_dev_null_target(next) {
                    return true;
                }
            }
        }
    }
    false
}

fn wget_writes_non_null_file(tokens: &[String]) -> bool {
    let mut i = 0usize;
    let mut writes = true;
    while i < tokens.len() {
        let raw = &tokens[i];
        let t = raw.trim_matches(['"', '\'']);
        if is_url_token(t) {
            i += 1;
            continue;
        }
        let tl = t.to_ascii_lowercase();
        if tl == "--spider" {
            return false;
        }
        if let Some(val) = tl.strip_prefix("--output-document=") {
            writes = !is_dev_null_or_stdout(val);
            i += 1;
            continue;
        }
        if tl == "--output-document" || t == "-O" {
            if let Some(next) = tokens.get(i + 1) {
                writes = !is_dev_null_or_stdout(next);
                i += 2;
                continue;
            }
        }
        if let Some((Some(val), step)) = extract_short_flag_value(t, tokens.get(i + 1), &['O']) {
            writes = !is_dev_null_or_stdout(val);
            i += step;
            continue;
        }
        i += 1;
    }
    writes || has_non_null_redirect(tokens)
}

fn fetch_writes_non_null_file(tokens: &[String]) -> bool {
    if has_non_null_redirect(tokens) {
        return true;
    }
    let mut i = 0usize;
    while i < tokens.len() {
        let raw = &tokens[i];
        let t = raw.trim_matches(['"', '\'']);
        if is_url_token(t) {
            i += 1;
            continue;
        }
        let tl = t.to_ascii_lowercase();
        if tl == "--remote-name" || tl == "--remote-name-all" {
            return true;
        }
        if tl == "--output" || tl == "-o" || tl == "-outfile" {
            if let Some(next) = tokens.get(i + 1) {
                if !is_dev_null_or_stdout(next) {
                    return true;
                }
                i += 2;
                continue;
            }
            return true;
        }
        if let Some(val) = tl.strip_prefix("--output=") {
            if !is_dev_null_or_stdout(val) {
                return true;
            }
            i += 1;
            continue;
        }
        if let Some((maybe_val, step)) = extract_short_flag_value(t, tokens.get(i + 1), &['o']) {
            match maybe_val {
                Some(val) => {
                    if !is_dev_null_or_stdout(val) {
                        return true;
                    }
                    i += step;
                    continue;
                }
                None => return true,
            }
        }
        if t.starts_with('-') && !t.starts_with("--") {
            let flags = &t[1..];
            if !flags.is_empty()
                && flags.bytes().all(|b| b.is_ascii_alphabetic())
                && flags.contains('O')
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn split_shell_stages(s: &str) -> Vec<&str> {
    split_shell_stages_inner(s, true, false)
}

fn split_shell_stages_inner(s: &str, respect_quotes: bool, split_pipes: bool) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if respect_quotes {
            if let Some(q) = quote {
                if q == b'"' && b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    quote = None;
                }
                i += 1;
                continue;
            }
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'\'' || b == b'"' {
                quote = Some(b);
                i += 1;
                continue;
            }
        }
        if matches!(b, b';' | b'\n' | b'\r') || (split_pipes && b == b'|') {
            out.push(&s[start..i]);
            let step = if split_pipes && b == b'|' && i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                2
            } else {
                1
            };
            i += step;
            start = i;
            continue;
        }
        if b == b'&' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'&' {
                out.push(&s[start..i]);
                i += 2;
                start = i;
                continue;
            }
            let is_fd_redir =
                (i > 0 && bytes[i - 1] == b'>') || (i + 1 < bytes.len() && bytes[i + 1] == b'>');
            if !is_fd_redir {
                out.push(&s[start..i]);
                i += 1;
                start = i;
                continue;
            }
        }
        i += 1;
    }
    if start <= bytes.len() {
        out.push(&s[start..]);
    }
    out
}
