use crate::model::{ByteSpan, Category, Finding, LoadedFile, SavingsScope, Severity};
use crate::parse::ac::LineIndex;
use crate::parse::markdown::MarkdownScan;
use crate::rules::security::r09b::heuristics::{
    is_non_secret_mode_value, is_plaintext_secret_literal, is_secret_suspect_key,
    looks_like_url_or_proto_relative, record_secret_literal, url_has_embedded_secret,
    url_query_or_fragment_has_secret,
};
use crate::rules::{make_fingerprint, RuleRunOptions};

const MAX_ENV_MD_PER_FILE: usize = 64;

/// Returns `true` for live `.env` files while excluding `.env.example`, `.env.sample`,
/// `.env.template`, `.env.dist`, `.env.defaults`, and `.env.schema`.
pub(super) fn is_live_dotenv_file(rel_path: &str) -> bool {
    let fname = rel_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(rel_path)
        .to_ascii_lowercase();
    if fname == ".env" {
        return true;
    }
    let Some(suffix) = fname.strip_prefix(".env.") else {
        return false;
    };
    !matches!(
        suffix,
        "example" | "sample" | "template" | "dist" | "defaults" | "schema" | "spec"
    ) && !suffix.ends_with(".example")
        && !suffix.ends_with(".sample")
        && !suffix.ends_with(".template")
        && !suffix.ends_with(".dist")
}

/// R09b line parser for live `.env` `KEY=VALUE` files (supporting `export `, quotes, trailing `#`).
pub(super) fn scan_live_dotenv_r09b(
    file: &LoadedFile,
    line_index: &LineIndex,
    findings: &mut Vec<Finding>,
    detected_literals: &mut Vec<String>,
) {
    let mut emitted = 0usize;
    let mut offset = 0usize;
    for line in file.content.split('\n') {
        let line_len = line.len();
        let trimmed = line.trim_end_matches('\r').trim();
        let line_start = offset;
        offset = offset.saturating_add(line_len + 1);

        if emitted >= MAX_ENV_MD_PER_FILE || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .or_else(|| trimmed.strip_prefix("export\t"))
            .unwrap_or(trimmed)
            .trim_start();
        let Some((raw_key, raw_val)) = body.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            continue;
        }
        let val = parse_dotenv_value(raw_val);
        if val.is_empty() {
            continue;
        }
        let end = (line_start + line.trim_end_matches('\r').len()).min(file.content.len());
        let range = line_index.span_to_range(&file.content, line_start, end);

        if looks_like_url_or_proto_relative(val) && url_has_embedded_secret(val, detected_literals)
        {
            let ord = emitted;
            emitted += 1;
            findings.push(Finding {
                rule_id: "R09b".to_string(),
                fingerprint: make_fingerprint(
                    "R09b",
                    file.layer,
                    Some(&file.rel_path),
                    &format!("env_url:{key}"),
                    ord,
                ),
                severity: Severity::Error,
                category: Category::Security,
                layer: file.layer,
                file: Some(file.rel_path.clone()),
                range: Some(range),
                related_locations: Vec::new(),
                matched_bytes: val.len() as u64,
                est_save_bytes: 0,
                savings_scope: SavingsScope::None,
                message: format!("URL credential literal detected in .env field '{key}'."),
                suggestion:
                    "Keep live credentials out of committed .env files; store only placeholders in .env.example."
                        .to_string(),
                suppressed: false,
                byte_span: Some(ByteSpan {
                    start: line_start,
                    end,
                }),
            });
            continue;
        }

        if is_secret_suspect_key(key)
            && !is_non_secret_mode_value(key, val)
            && is_plaintext_secret_literal(val)
        {
            record_secret_literal(val, detected_literals);
            let ord = emitted;
            emitted += 1;
            findings.push(Finding {
                rule_id: "R09b".to_string(),
                fingerprint: make_fingerprint(
                    "R09b",
                    file.layer,
                    Some(&file.rel_path),
                    &format!("env:{key}"),
                    ord,
                ),
                severity: Severity::Error,
                category: Category::Security,
                layer: file.layer,
                file: Some(file.rel_path.clone()),
                range: Some(range),
                related_locations: Vec::new(),
                matched_bytes: val.len() as u64,
                est_save_bytes: 0,
                savings_scope: SavingsScope::None,
                message: format!("Hardcoded secret literal detected in .env field '{key}'."),
                suggestion:
                    "Move live secrets to a secret manager or local untracked env file and commit only .env.example."
                        .to_string(),
                suppressed: false,
                byte_span: Some(ByteSpan {
                    start: line_start,
                    end,
                }),
            });
        }
    }
}

fn parse_dotenv_value(raw: &str) -> &str {
    let t = raw.trim();
    if let Some(rest) = t.strip_prefix('"') {
        let bytes = rest.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                return &rest[..i];
            }
            i += 1;
        }
        return rest;
    }
    if let Some(rest) = t.strip_prefix('\'') {
        if let Some(end) = rest.find('\'') {
            return &rest[..end];
        }
        return rest;
    }
    if let Some(hash_pos) = t.find(" #") {
        t[..hash_pos].trim_end()
    } else if let Some(hash_pos) = t.find("\t#") {
        t[..hash_pos].trim_end()
    } else {
        t
    }
}

/// R09b scanner for embedded URL credentials in Markdown/MDC/instruction files.
/// Respects fenced code blocks (`warn` unless `--scan-examples`, else `error`) and skips
/// canonical doc-example credentials like `user:pass@localhost`.
pub(super) fn scan_markdown_url_creds_r09b(
    file: &LoadedFile,
    line_index: &LineIndex,
    md_scan: Option<&MarkdownScan>,
    opts: &RuleRunOptions,
    findings: &mut Vec<Finding>,
    detected_literals: &mut Vec<String>,
) {
    let mut pos = 0usize;
    let mut emitted = 0usize;
    while emitted < MAX_ENV_MD_PER_FILE {
        let Some((start, end)) = find_next_url_span(&file.content, pos) else {
            break;
        };
        pos = end;
        let url = &file.content[start..end];
        let has_secret = if is_doc_example_url_cred(url) {
            url_query_or_fragment_has_secret(url, detected_literals)
        } else {
            url_has_embedded_secret(url, detected_literals)
        };
        if !has_secret {
            continue;
        }
        let in_fence = md_scan
            .map(|md| md.is_in_closed_fence(start))
            .unwrap_or(false);
        let severity = if in_fence && !opts.scan_examples {
            Severity::Warn
        } else {
            Severity::Error
        };
        let range = line_index.span_to_range(&file.content, start, end);
        let fence_note = if in_fence {
            " inside fenced code block"
        } else {
            ""
        };
        let ord = emitted;
        emitted += 1;
        findings.push(Finding {
            rule_id: "R09b".to_string(),
            fingerprint: make_fingerprint(
                "R09b",
                file.layer,
                Some(&file.rel_path),
                "md_url_cred",
                ord,
            ),
            severity,
            category: Category::Security,
            layer: file.layer,
            file: Some(file.rel_path.clone()),
            range: Some(range),
            related_locations: Vec::new(),
            matched_bytes: (end - start) as u64,
            est_save_bytes: 0,
            savings_scope: SavingsScope::None,
            message: format!("Embedded URL credential detected{fence_note}."),
            suggestion:
                "Replace hardcoded URL credentials with environment variable placeholders and rotate any exposed secret."
                    .to_string(),
            suppressed: false,
            byte_span: Some(ByteSpan { start, end }),
        });
    }
}

fn find_next_url_span(content: &str, mut from: usize) -> Option<(usize, usize)> {
    let bytes = content.as_bytes();
    while let Some(slice) = content.get(from..) {
        let rel = slice.find("://")?;
        let sep = from + rel;
        let mut start = sep;
        while start > from {
            let b = bytes[start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
                start -= 1;
            } else {
                break;
            }
        }
        if start == sep || !bytes[start].is_ascii_alphabetic() {
            from = sep + 3;
            continue;
        }
        let mut end = sep + 3;
        while end < bytes.len() {
            let b = bytes[end];
            if b.is_ascii_whitespace()
                || matches!(b, b'"' | b'\'' | b'`' | b'<' | b'>' | b')' | b']' | b'}')
            {
                break;
            }
            end += 1;
        }
        while end > sep + 3 && matches!(bytes[end - 1], b',' | b';' | b'.') {
            end -= 1;
        }
        if end > sep + 3 {
            return Some((start, end));
        }
        from = sep + 3;
    }
    None
}

fn is_doc_example_url_cred(url: &str) -> bool {
    let Some((_, after)) = url.split_once("://") else {
        return false;
    };
    let auth_end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let auth = &after[..auth_end];
    let Some((userinfo, host_port)) = auth.rsplit_once('@') else {
        return false;
    };
    let ui_low = userinfo.to_ascii_lowercase();
    let host_low = host_port
        .split(':')
        .next()
        .unwrap_or(host_port)
        .to_ascii_lowercase();
    let example_host = matches!(
        host_low.as_str(),
        "localhost"
            | "127.0.0.1"
            | "example.com"
            | "example.org"
            | "example.net"
            | "host"
            | "hostname"
            | "db"
            | "postgres"
            | "mysql"
            | "redis"
            | "proxy"
    ) || host_low.ends_with(".example.com")
        || host_low.ends_with(".invalid")
        || host_low.ends_with(".localhost");
    let example_cred = matches!(
        ui_low.as_str(),
        "user:pass"
            | "user:password"
            | "username:password"
            | "admin:admin"
            | "admin:pass"
            | "admin:password"
            | "postgres:postgres"
            | "root:root"
            | "root:password"
            | "foo:bar"
            | "login:password"
            | "dbuser:dbpass"
    );
    example_host && example_cred
}
