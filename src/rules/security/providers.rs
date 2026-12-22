use std::sync::OnceLock;

use crate::parse::ac::AhoCorasick;

#[derive(Debug, Clone, Copy)]
pub(super) struct ProviderSpec {
    pub(super) kind: &'static str,
    pub(super) prefix: &'static str,
    pub(super) label: &'static str,
}

pub(super) const PROVIDERS: &[ProviderSpec] = &[
    ProviderSpec {
        kind: "openai_project",
        prefix: "sk-proj-",
        label: "OpenAI project key",
    },
    ProviderSpec {
        kind: "openai_service",
        prefix: "sk-svcacct-",
        label: "OpenAI service account key",
    },
    ProviderSpec {
        kind: "anthropic_api",
        prefix: "sk-ant-api03-",
        label: "Anthropic API key",
    },
    ProviderSpec {
        kind: "anthropic_admin",
        prefix: "sk-ant-admin01-",
        label: "Anthropic admin key",
    },
    ProviderSpec {
        kind: "github_fine_grained",
        prefix: "github_pat_",
        label: "GitHub fine-grained PAT",
    },
    ProviderSpec {
        kind: "github_classic_pat",
        prefix: "ghp_",
        label: "GitHub classic PAT",
    },
    ProviderSpec {
        kind: "github_oauth",
        prefix: "gho_",
        label: "GitHub OAuth token",
    },
    ProviderSpec {
        kind: "github_user_token",
        prefix: "ghu_",
        label: "GitHub user-to-server token",
    },
    ProviderSpec {
        kind: "github_refresh_token",
        prefix: "ghr_",
        label: "GitHub refresh token",
    },
    ProviderSpec {
        kind: "github_app_install",
        prefix: "ghs_",
        label: "GitHub App installation token",
    },
    ProviderSpec {
        kind: "aws_access_key",
        prefix: "AKIA",
        label: "AWS access key ID",
    },
    ProviderSpec {
        kind: "aws_session_access_key",
        prefix: "ASIA",
        label: "AWS temporary access key ID",
    },
    ProviderSpec {
        kind: "gitlab_pat",
        prefix: "glpat-",
        label: "GitLab personal access token",
    },
    ProviderSpec {
        kind: "gitlab_runner_token",
        prefix: "glrt-",
        label: "GitLab runner token",
    },
    ProviderSpec {
        kind: "gitlab_deploy_token",
        prefix: "gldt-",
        label: "GitLab deploy token",
    },
    ProviderSpec {
        kind: "npm_token",
        prefix: "npm_",
        label: "npm access token",
    },
    ProviderSpec {
        kind: "pypi_token",
        prefix: "pypi-",
        label: "PyPI API token",
    },
    ProviderSpec {
        kind: "slack_bot_token",
        prefix: "xoxb-",
        label: "Slack bot token",
    },
    ProviderSpec {
        kind: "slack_user_token",
        prefix: "xoxp-",
        label: "Slack user token",
    },
    ProviderSpec {
        kind: "slack_app_token",
        prefix: "xoxa-",
        label: "Slack app token",
    },
    ProviderSpec {
        kind: "slack_refresh_token",
        prefix: "xoxr-",
        label: "Slack refresh token",
    },
    ProviderSpec {
        kind: "huggingface_token",
        prefix: "hf_",
        label: "Hugging Face API token",
    },
    ProviderSpec {
        kind: "stripe_secret_key",
        prefix: "sk_live_",
        label: "Stripe live secret key",
    },
    ProviderSpec {
        kind: "stripe_restricted_key",
        prefix: "rk_live_",
        label: "Stripe live restricted key",
    },
    ProviderSpec {
        kind: "sendgrid_api_key",
        prefix: "SG.",
        label: "SendGrid API key",
    },
    ProviderSpec {
        kind: "google_api_key",
        prefix: "AIza",
        label: "Google API key",
    },
    ProviderSpec {
        kind: "pem_private_key",
        prefix: "-----BEGIN ",
        label: "PEM/PGP private key",
    },
];

static R09A_AC: OnceLock<AhoCorasick> = OnceLock::new();

pub(super) fn r09a_automaton() -> &'static AhoCorasick {
    R09A_AC.get_or_init(|| {
        let prefixes: Vec<&str> = PROVIDERS.iter().map(|p| p.prefix).collect();
        AhoCorasick::build(&prefixes, false).expect("static R09a prefixes fit caps")
    })
}

/// Central redaction helper used by `report::redact_string()` to guarantee zero secret leakage
/// in ANY output string. Fails closed: masks known-prefix runs even when near-valid,
/// and redacts any unprocessed tail on AC cap.
pub fn redact_secrets_in_text(input: &str) -> String {
    let scan = r09a_automaton().find_all(input);
    if scan.matches.is_empty() && !scan.cap_reached {
        return input.to_string();
    }

    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    let mut last_scanned_end = 0usize;
    let mut last_replaced_end = 0usize;
    for m in scan.matches {
        last_scanned_end = last_scanned_end.max(m.end);
        if m.start < last_replaced_end {
            continue;
        }
        let spec = &PROVIDERS[m.pattern_id];
        if let Some((end, redacted)) = validate_provider_token(input, m.start, spec) {
            let (final_end, final_redacted) = if spec.kind == "pem_private_key" {
                extend_unterminated_pem_for_redaction(input, m.start, end, redacted)
            } else {
                (end, redacted)
            };
            last_replaced_end = final_end;
            replacements.push((m.start, final_end, final_redacted));
        } else if let Some((end, redacted)) = redact_near_provider_token(input, m.start, spec) {
            last_replaced_end = end;
            replacements.push((m.start, end, redacted));
        }
    }
    if replacements.is_empty() && !scan.cap_reached {
        return input.to_string();
    }

    replacements.sort_by_key(|(s, e, _)| (*s, *e));
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    for (start, end, rep) in replacements {
        if start < cursor {
            continue;
        }
        out.push_str(&input[cursor..start]);
        out.push_str(&rep);
        cursor = end;
    }
    if scan.cap_reached {
        let safe_cut = cursor.max(last_scanned_end).min(input.len());
        if safe_cut > cursor {
            out.push_str(&input[cursor..safe_cut]);
        }
        if safe_cut < input.len() {
            let tail_len = input.len() - safe_cut;
            out.push_str(&format!("***[REDACTED tail_len={tail_len}]"));
        }
    } else {
        out.push_str(&input[cursor..]);
    }
    out
}

/// Conservative redaction fallback for over-length or placeholder-adjacent provider-prefix runs
/// so output redaction never leaks a real key that sits outside exact R09a length bounds.
fn redact_near_provider_token(
    text: &str,
    start: usize,
    spec: &ProviderSpec,
) -> Option<(usize, String)> {
    if spec.kind == "pem_private_key" {
        return None;
    }
    let bytes = text.as_bytes();
    if start > 0 && has_word_prefix_char(text, start) {
        return None;
    }
    let body_start = start + spec.prefix.len();
    if body_start >= bytes.len() {
        return None;
    }
    if text[body_start..].starts_with("***[REDACTED") {
        return None;
    }
    let mut end = body_start;
    match spec.kind {
        "aws_access_key" | "aws_session_access_key" => {
            // Restrict AWS near-redaction strictly to [A-Z0-9] so identifiers like AKIA_PACIFIC_*
            // or ASIA_PACIFIC_* are never corrupted.
            while end < bytes.len()
                && (bytes[end].is_ascii_uppercase() || bytes[end].is_ascii_digit())
            {
                end += 1;
            }
            if end - body_start < 16 || has_token_suffix_char(text, end) {
                return None;
            }
        }
        "npm_token" | "huggingface_token" => {
            // Strictly alphanumeric so env/config identifiers like npm_package_config_* or
            // hf_transformers_cache_* are never corrupted.
            while end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
                end += 1;
            }
            if end - body_start < 20 || has_token_suffix_char(text, end) {
                return None;
            }
        }
        "sendgrid_api_key" => {
            while end < bytes.len() && is_ghs_char(bytes[end]) {
                end += 1;
            }
            while end > body_start && bytes[end - 1] == b'.' {
                end -= 1;
            }
            let body = &text[body_start..end];
            if !is_valid_sendgrid_body(body) {
                return None;
            }
        }
        _ => {
            while end < bytes.len() && is_ghs_char(bytes[end]) {
                end += 1;
            }
            while end > body_start && bytes[end - 1] == b'.' {
                end -= 1;
            }
            let body_len = end - body_start;
            if body_len < 16 {
                return None;
            }
        }
    }
    let len = end - start;
    Some((end, format!("{}***[REDACTED len={len}]", spec.prefix)))
}

/// Validates exact provider grammar at `start` and returns `(end_byte, "<safe_prefix>***[REDACTED len=N]")`.
pub(super) fn validate_provider_token(
    text: &str,
    start: usize,
    spec: &ProviderSpec,
) -> Option<(usize, String)> {
    let bytes = text.as_bytes();
    if start > 0 && has_word_prefix_char(text, start) {
        return None;
    }

    let body_start = start + spec.prefix.len();
    if body_start > bytes.len() {
        return None;
    }

    if spec.kind == "pem_private_key" {
        return validate_pem_private_key(text, start, body_start);
    }

    let mut end = body_start;
    match spec.kind {
        "openai_project" | "openai_service" | "anthropic_api" | "anthropic_admin" => {
            while end < bytes.len() && is_token_url_char(bytes[end]) {
                end += 1;
            }
            let body_len = end - body_start;
            if !(20..=256).contains(&body_len) || has_token_suffix_char(text, end) {
                return None;
            }
        }
        "github_fine_grained" => {
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            let body = &text[body_start..end];
            if !(22..=255).contains(&body.len())
                || !body.contains('_')
                || has_token_suffix_char(text, end)
            {
                return None;
            }
        }
        "github_classic_pat" | "github_oauth" | "github_user_token" | "github_refresh_token" => {
            while end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
                end += 1;
            }
            let body_len = end - body_start;
            if !(36..=255).contains(&body_len) || has_token_suffix_char(text, end) {
                return None;
            }
        }
        "github_app_install" => {
            // Split grammar: legacy 36-char alphanumeric OR post-2026-10-02 stateless 3-part JWT.
            while end < bytes.len() && is_ghs_char(bytes[end]) {
                end += 1;
            }
            while end > body_start && bytes[end - 1] == b'.' {
                end -= 1;
            }
            let body = &text[body_start..end];
            if !is_valid_ghs_body(body) || has_token_suffix_char(text, end) {
                return None;
            }
        }
        "aws_access_key" | "aws_session_access_key" => {
            while end < bytes.len()
                && (bytes[end].is_ascii_uppercase() || bytes[end].is_ascii_digit())
            {
                end += 1;
            }
            if end - body_start != 16 || has_token_suffix_char(text, end) {
                return None;
            }
        }
        "gitlab_pat" | "gitlab_runner_token" | "gitlab_deploy_token" => {
            while end < bytes.len() && (is_token_url_char(bytes[end]) || bytes[end] == b'.') {
                end += 1;
            }
            let body_len = end - body_start;
            if !(20..=255).contains(&body_len) || has_token_suffix_char(text, end) {
                return None;
            }
        }
        "npm_token" => {
            while end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
                end += 1;
            }
            let body_len = end - body_start;
            if !(36..=64).contains(&body_len) || has_token_suffix_char(text, end) {
                return None;
            }
        }
        "pypi_token" => {
            while end < bytes.len() && is_token_url_char(bytes[end]) {
                end += 1;
            }
            let body = &text[body_start..end];
            if !(40..=256).contains(&body.len())
                || (!body.starts_with("AgEI") && body.len() < 60)
                || has_token_suffix_char(text, end)
            {
                return None;
            }
        }
        "slack_bot_token" | "slack_user_token" | "slack_app_token" | "slack_refresh_token" => {
            while end < bytes.len() && is_token_url_char(bytes[end]) {
                end += 1;
            }
            let body = &text[body_start..end];
            if !(20..=256).contains(&body.len())
                || !body.contains('-')
                || has_token_suffix_char(text, end)
            {
                return None;
            }
        }
        "huggingface_token" => {
            while end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
                end += 1;
            }
            let body_len = end - body_start;
            if !(30..=128).contains(&body_len) || has_token_suffix_char(text, end) {
                return None;
            }
        }
        "stripe_secret_key" | "stripe_restricted_key" => {
            while end < bytes.len() && is_token_url_char(bytes[end]) {
                end += 1;
            }
            let body_len = end - body_start;
            if !(24..=256).contains(&body_len) || has_token_suffix_char(text, end) {
                return None;
            }
        }
        "sendgrid_api_key" => {
            while end < bytes.len() && is_ghs_char(bytes[end]) {
                end += 1;
            }
            while end > body_start && bytes[end - 1] == b'.' {
                end -= 1;
            }
            let body = &text[body_start..end];
            if !is_valid_sendgrid_body(body) || has_token_suffix_char(text, end) {
                return None;
            }
        }
        "google_api_key" => {
            while end < bytes.len() && is_token_url_char(bytes[end]) {
                end += 1;
            }
            if end - body_start != 35 || has_token_suffix_char(text, end) {
                return None;
            }
        }
        _ => return None,
    }

    let body = &text[body_start..end];
    if is_placeholder_token(&text[start..end], body) {
        return None;
    }

    let len = end - start;
    Some((end, format!("{}***[REDACTED len={len}]", spec.prefix)))
}

const MAX_PEM_HEADER_SCAN: usize = 32 + "PRIVATE KEY-----".len();
const MAX_PEM_BODY_SCAN: usize = 64 * 1024;

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    let mut b = max_bytes.min(s.len());
    while b > 0 && !s.is_char_boundary(b) {
        b -= 1;
    }
    b
}

fn find_private_key_header_end(line: &str) -> Option<(usize, &'static str)> {
    for (marker, end_marker) in [
        ("PRIVATE KEY-----", "PRIVATE KEY-----"),
        ("PGP PRIVATE KEY BLOCK-----", "PGP PRIVATE KEY BLOCK-----"),
    ] {
        if let Some(pos) = line.find(marker) {
            return Some((pos, end_marker));
        }
    }
    None
}

fn validate_pem_private_key(
    text: &str,
    start: usize,
    body_start: usize,
) -> Option<(usize, String)> {
    let rest = &text[body_start..];
    let hdr_window = &rest[..floor_char_boundary(rest, MAX_PEM_HEADER_SCAN)];
    let line_end = hdr_window.find('\n').unwrap_or(hdr_window.len());
    let header_tail = &hdr_window[..line_end];
    let (marker_pos, marker) = find_private_key_header_end(header_tail)?;
    let mid = &header_tail[..marker_pos];
    if mid.len() > 32
        || !mid
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')
    {
        return None;
    }
    let mut end = body_start + marker_pos + marker.len();
    let after_header = &text[end..];
    let body_window = &after_header[..floor_char_boundary(after_header, MAX_PEM_BODY_SCAN)];
    if let Some(end_rel) = body_window.find("-----END ") {
        // Do not cross another BEGIN header while extending to matching END line.
        let before_end = &body_window[..end_rel];
        if !before_end.contains("-----BEGIN ") {
            let end_line_slice = &body_window[end_rel..];
            let end_hdr =
                &end_line_slice[..floor_char_boundary(end_line_slice, MAX_PEM_HEADER_SCAN + 16)];
            let eol = end_hdr.find('\n').unwrap_or(end_hdr.len());
            if let Some((after_end, end_marker)) = find_private_key_header_end(&end_hdr[..eol]) {
                end = end + end_rel + after_end + end_marker.len();
            }
        }
    }
    let len = end - start;
    Some((end, format!("-----BEGIN ***[REDACTED len={len}]")))
}

/// Linear-time output redaction extension for PEM private keys whose `-----END ...-----` footer
/// is missing or lies beyond `MAX_PEM_BODY_SCAN`, ensuring key bodies never survive `redact_string`.
fn extend_unterminated_pem_for_redaction(
    text: &str,
    start: usize,
    matched_end: usize,
    matched_redacted: String,
) -> (usize, String) {
    if text[start..matched_end].contains("-----END ") {
        return (matched_end, matched_redacted);
    }
    let mut end = matched_end;
    let bytes = text.as_bytes();
    let mut seen_pem_header_kv = false;

    // Consume any inline key material on the remainder of the BEGIN line itself.
    let first_nl = text[end..]
        .find('\n')
        .map(|off| end + off)
        .unwrap_or(text.len());
    let inline_tail = text[end..first_nl].trim();
    if !inline_tail.is_empty() && is_pem_body_token(inline_tail) {
        end = first_nl;
    }

    let mut pos = first_nl;
    while pos < bytes.len() {
        let line_start = if bytes[pos] == b'\n' {
            pos + 1
        } else if bytes[pos] == b'\r' {
            if pos + 1 < bytes.len() && bytes[pos + 1] == b'\n' {
                pos + 2
            } else {
                pos + 1
            }
        } else {
            pos
        };
        if line_start >= bytes.len() {
            break;
        }
        let line_end = text[line_start..]
            .find('\n')
            .map(|off| line_start + off)
            .unwrap_or(bytes.len());
        let line = text[line_start..line_end].trim();

        if line.starts_with("-----BEGIN ") {
            break;
        }
        if line.starts_with("-----END ")
            && (line.contains("PRIVATE KEY-----") || line.contains("PGP PRIVATE KEY BLOCK-----"))
        {
            end = line_end;
            break;
        }
        if line.is_empty() {
            if seen_pem_header_kv {
                seen_pem_header_kv = false;
                end = line_end;
                pos = line_end;
                continue;
            }
            break;
        }
        if is_pem_header_metadata_line(line) {
            seen_pem_header_kv = true;
            end = line_end;
            pos = line_end;
            continue;
        }
        if is_pem_body_token(line) {
            seen_pem_header_kv = false;
            end = line_end;
            pos = line_end;
            continue;
        }
        break;
    }

    if end == matched_end {
        (matched_end, matched_redacted)
    } else {
        let len = end - start;
        (end, format!("-----BEGIN ***[REDACTED len={len}]"))
    }
}

fn is_pem_header_metadata_line(line: &str) -> bool {
    line.starts_with("Proc-Type:")
        || line.starts_with("DEK-Info:")
        || line.starts_with("Version:")
        || line.starts_with("Comment:")
        || line.starts_with("MessageID:")
        || line.starts_with("Hash:")
        || line.starts_with("Charset:")
}

fn is_pem_body_token(line: &str) -> bool {
    !line.is_empty()
        && line.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-' | b' ' | b'\t')
        })
        && line
            .bytes()
            .any(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        && !line.contains("  ")
        && line.split_whitespace().count() == 1
}

fn is_valid_sendgrid_body(body: &str) -> bool {
    let mut parts = body.split('.');
    let (Some(p1), Some(p2), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    p1.len() == 22
        && p2.len() == 43
        && p1.bytes().all(is_token_url_char)
        && p2.bytes().all(is_token_url_char)
}

fn is_valid_ghs_body(body: &str) -> bool {
    if body.len() == 36 && body.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return true;
    }
    if !(36..=1024).contains(&body.len()) {
        return false;
    }
    let mut parts = body.split('.');
    let (Some(p1), Some(p2), Some(p3), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let valid_part = |p: &str| p.len() >= 4 && p.bytes().all(is_token_url_char);
    valid_part(p1) && valid_part(p2) && valid_part(p3)
}

fn has_word_prefix_char(text: &str, start: usize) -> bool {
    text[..start]
        .chars()
        .next_back()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn has_token_suffix_char(text: &str, end: usize) -> bool {
    text[end..]
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[inline]
pub(super) fn is_token_url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

#[inline]
pub(super) fn is_ghs_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.'
}

const PROVIDER_STRONG_PLACEHOLDER_WORDS: &[&str] = &[
    "example",
    "placeholder",
    "dummy",
    "fake",
    "sample",
    "changeme",
    "redacted",
    "your",
    "test",
    "todo",
    "replace",
    "insert",
    "mock",
    "demo",
];

const PROVIDER_GENERIC_DOC_WORDS: &[&str] = &[
    "api", "key", "keys", "token", "tokens", "secret", "secrets", "pass", "password", "auth",
    "client", "access", "refresh", "private", "project", "app", "service", "value", "val", "here",
    "for", "docs", "doc", "only", "id", "name", "string", "var", "env", "prod", "dev", "local",
    "org", "user", "admin",
];

/// Whole-body placeholder check for R09a provider tokens.
/// Never exempts a real-format token merely because it contains a placeholder substring or short
/// repeated run (e.g. `ghp_SampleZZZZ...`, `sk-proj-fake1234...`, `ghp_xxxx0123...`).
pub(super) fn is_placeholder_token(full_token: &str, body: &str) -> bool {
    // Canonical AWS documentation example access key IDs
    if (full_token.starts_with("AKIA") || full_token.starts_with("ASIA"))
        && body == "IOSFODNN7EXAMPLE"
    {
        return true;
    }
    if body.is_empty() {
        return false;
    }

    let low = body.to_ascii_lowercase();
    let alnum: Vec<u8> = low.bytes().filter(|b| b.is_ascii_alphanumeric()).collect();
    if alnum.is_empty() {
        return false;
    }
    // Whole body consists solely of repeated placeholder filler chars (`x` or `0`)
    if alnum.iter().all(|&b| b == b'x') || alnum.iter().all(|&b| b == b'0') {
        return true;
    }

    // Placeholder word prefix immediately followed solely by repeated `0` or `x` filler
    // (e.g. provider prefix + `example` + all-`0` or all-`x` tail).
    for word in PROVIDER_STRONG_PLACEHOLDER_WORDS {
        if let Some(rest) = low.strip_prefix(word) {
            let rest_alnum: Vec<u8> = rest.bytes().filter(|b| b.is_ascii_alphanumeric()).collect();
            if !rest_alnum.is_empty()
                && (rest_alnum.iter().all(|&b| b == b'0') || rest_alnum.iter().all(|&b| b == b'x'))
            {
                return true;
            }
        }
    }

    // Delimiter-separated (`_` or `-`) doc-placeholder body where EVERY segment is a known
    // placeholder/doc word or trivial sequential/repeated filler
    // (e.g. `example_placeholder_key_value_1234567890`, `dummy-sample-key-for-docs-only-12345`).
    if low.contains('_') || low.contains('-') {
        let segments: Vec<&str> = low.split(['_', '-']).filter(|w| !w.is_empty()).collect();
        if segments.len() >= 2
            && segments
                .iter()
                .any(|w| PROVIDER_STRONG_PLACEHOLDER_WORDS.contains(w))
            && segments.iter().all(|w| {
                PROVIDER_STRONG_PLACEHOLDER_WORDS.contains(w)
                    || PROVIDER_GENERIC_DOC_WORDS.contains(w)
                    || is_trivial_token_filler(w)
            })
        {
            return true;
        }
    }

    false
}

fn is_trivial_token_filler(seg: &str) -> bool {
    let b = seg.as_bytes();
    (b.len() >= 2 && (b.iter().all(|&c| c == b'x') || b.iter().all(|&c| c == b'0')))
        || matches!(
            seg,
            "123"
                | "1234"
                | "12345"
                | "123456"
                | "1234567"
                | "12345678"
                | "123456789"
                | "1234567890"
        )
}
