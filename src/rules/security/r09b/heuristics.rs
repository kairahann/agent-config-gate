use crate::parse::markdown::percent_decode_utf8;

use super::super::providers::{validate_provider_token, PROVIDERS};

const SUSPECT_KEY_SEGMENTS: &[&str] = &[
    "KEY",
    "APIKEY",
    "TOKEN",
    "ACCESSTOKEN",
    "AUTHTOKEN",
    "REFRESHTOKEN",
    "IDTOKEN",
    "BEARER",
    "COOKIE",
    "BEARERTOKEN",
    "SECRET",
    "APISECRET",
    "CLIENTSECRET",
    "PASSWORD",
    "PASSWD",
    "PASS",
    "PWD",
    "PASSPHRASE",
    "AUTH",
    "AUTHORIZATION",
    "CREDENTIAL",
    "CREDENTIALS",
    "PRIVATE",
    "PRIVATEKEY",
    "SIGNINGKEY",
    "MASTERKEY",
    "ENCRYPTIONKEY",
];

const ALLOWLISTED_NON_SECRET_KEYS: &[&str] = &[
    "MAX_TOKENS",
    "MAX_TOKENS_FIELD",
    "MAX_OUTPUT_TOKENS",
    "TOKEN_LIMIT",
    "PUBLIC_KEY",
    "PUBLIC_KEYS",
    "KEY_PATH",
    "KEY_PATHS",
    "KEY_FILE",
    "KEY_FILES",
    "KEYBOARD_LAYOUT",
    "AUTHOR",
    "BYPASS_CACHE",
    "TOKENIZERS_PARALLELISM",
    "PASS_RATE",
    "PWD",
];

const URL_KEY_SUFFIXES: &[&str] = &["URL", "URI", "ENDPOINT", "HREF"];

const PATH_FILE_EXTENSIONS: &[&str] = &[
    "pem", "key", "crt", "cer", "pub", "p12", "pfx", "jks", "json", "jsonc", "yaml", "yml", "toml",
    "env", "txt", "conf", "cfg", "ini", "sock", "der", "csr",
];

const CLI_NON_SECRET_MODE_WORDS: &[&str] = &[
    "prompt",
    "stdin",
    "env",
    "file",
    "none",
    "ask",
    "default",
    "interactive",
    "keyring",
    "keychain",
    "oauth",
    "basic",
    "bearer",
    "auto",
    "system",
];

const SAFE_CONFIG_MODE_WORDS: &[&str] = &[
    "prompt",
    "stdin",
    "interactive",
    "keyring",
    "keychain",
    "oauth",
    "basic",
    "bearer",
    "none",
    "ask",
    "auto",
];

const SELECTOR_KEY_SUFFIXES: &[&str] = &[
    "MODE", "TYPE", "METHOD", "SCHEME", "FLOW", "STRATEGY", "SOURCE", "STORAGE", "BACKEND",
];

const SELECTOR_EXTRA_MODE_WORDS: &[&str] = &[
    "env", "file", "default", "system", "jwt", "mtls", "oidc", "pkce", "saml", "digest",
];

const NON_R09A_TOKEN_PREFIXES: &[&str] = &[
    "glpat-", "glrt-", "gldt-", "npm_", "pypi-", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "sk_", "pk_",
    "rk_", "sg.", "hf_", "pat_", "tok_", "token_", "key_", "secret_", "api_key", "apikey",
];

pub(in crate::rules::security) fn record_secret_literal(
    raw: &str,
    detected_literals: &mut Vec<String>,
) {
    let trimmed = raw.trim();
    if trimmed.len() >= 6 {
        detected_literals.push(trimmed.to_string());
    }
    let stripped = strip_auth_scheme_prefix(trimmed);
    if stripped.len() >= 6 && stripped != trimmed {
        detected_literals.push(stripped.to_string());
    }
}

pub(super) fn split_command_tokens(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut quote_escaped = false;
    let mut chars = cmd.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if quote_escaped && ch == '\\' && chars.peek() == Some(&q) {
                    let _ = chars.next();
                    quote = None;
                    quote_escaped = false;
                } else if !quote_escaped
                    && q == '"'
                    && ch == '\\'
                    && matches!(chars.peek(), Some('"' | '\\'))
                {
                    if let Some(next_ch) = chars.next() {
                        cur.push(next_ch);
                    }
                } else if !quote_escaped && ch == q {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            None => {
                if ch == '\\' && matches!(chars.peek(), Some('"' | '\'')) {
                    if let Some(q) = chars.next() {
                        quote = Some(q);
                        quote_escaped = true;
                    }
                } else if ch == '$' && chars.peek() == Some(&'\'') {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\'' {
                            break;
                        }
                        if c == '\\' {
                            match chars.next() {
                                Some('t') => cur.push('\t'),
                                Some('n') => cur.push('\n'),
                                Some('r') => cur.push('\r'),
                                Some('f') => cur.push('\x0c'),
                                Some('v') => cur.push('\x0b'),
                                Some('\\') => cur.push('\\'),
                                Some('\'') => cur.push('\''),
                                Some('"') => cur.push('"'),
                                Some(other) => {
                                    cur.push('\\');
                                    cur.push(other);
                                }
                                None => cur.push('\\'),
                            }
                        } else {
                            cur.push(c);
                        }
                    }
                } else if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                    quote_escaped = false;
                } else if ch.is_whitespace() {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                } else {
                    cur.push(ch);
                }
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub(super) fn is_cli_mode_word(val: &str) -> bool {
    let low = val.trim().to_ascii_lowercase();
    CLI_NON_SECRET_MODE_WORDS.contains(&low.as_str())
}

pub(in crate::rules::security) fn is_non_secret_mode_value(key: &str, raw_val: &str) -> bool {
    let trimmed = raw_val.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    if SAFE_CONFIG_MODE_WORDS.contains(&low.as_str()) {
        return true;
    }
    let segments = split_key_segments(key);
    if segments
        .last()
        .is_some_and(|last| SELECTOR_KEY_SUFFIXES.contains(&last.as_str()))
    {
        return SELECTOR_EXTRA_MODE_WORDS.contains(&low.as_str());
    }
    // Narrow safe env-var name exemption (e.g. Codex bearer_token_env_var = "MY_API_TOKEN").
    // Strictly trailing ENV_VAR or ENV_NAME (NEVER ENV_KEY, since PROD_ENV_KEY can be a real secret!).
    if is_env_var_reference_key(&segments) && is_valid_env_var_name(trimmed) {
        return true;
    }
    false
}

fn is_env_var_reference_key(segments: &[String]) -> bool {
    segments.len() >= 2
        && segments[segments.len() - 2] == "ENV"
        && matches!(segments[segments.len() - 1].as_str(), "VAR" | "NAME")
}

fn is_valid_env_var_name(val: &str) -> bool {
    let bytes = val.as_bytes();
    if !(2..=64).contains(&bytes.len()) || !bytes[0].is_ascii_uppercase() {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
    {
        return false;
    }
    if has_known_provider_token_prefix(val) {
        return false;
    }
    // Reject pure uppercase hex strings >= 16 chars without underscores (looks like a real key/token).
    if val.len() >= 16 && !val.contains('_') && bytes.iter().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    true
}

fn has_known_provider_token_prefix(s: &str) -> bool {
    PROVIDERS.iter().any(|spec| {
        s.match_indices(spec.prefix)
            .any(|(pos, _)| validate_provider_token(s, pos, spec).is_some())
    })
}

fn is_url_userinfo_token_like(raw: &str) -> bool {
    let ui = raw.trim();
    if ui.is_empty() {
        return false;
    }
    if has_known_provider_token_prefix(ui) {
        return true;
    }
    let low = ui.to_ascii_lowercase();
    if NON_R09A_TOKEN_PREFIXES
        .iter()
        .any(|prefix| low.starts_with(prefix))
    {
        return true;
    }
    if ui.len() >= 24 {
        return true;
    }
    if ui
        .bytes()
        .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
    {
        return true;
    }
    if ui.len() >= 12 {
        let has_upper = ui.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = ui.bytes().any(|b| b.is_ascii_lowercase());
        let digit_count = ui.bytes().filter(|b| b.is_ascii_digit()).count();
        let has_digit = digit_count > 0;
        let is_all_hex = ui.bytes().all(|b| b.is_ascii_hexdigit());
        if ui.len() >= 16 && is_all_hex && has_digit && (has_lower || has_upper) {
            return true;
        }
        if has_digit
            && (has_lower || has_upper)
            && ((has_upper && has_lower) || digit_count >= 4 || ui.len() >= 16)
        {
            return true;
        }
    }
    false
}

pub(super) fn has_known_network_url_scheme(s: &str) -> bool {
    let trimmed = s.trim();
    if let Some(scheme_pos) = trimmed.find("://") {
        let scheme = trimmed[..scheme_pos].to_ascii_lowercase();
        return matches!(
            scheme.as_str(),
            "http"
                | "https"
                | "ws"
                | "wss"
                | "ftp"
                | "ftps"
                | "postgres"
                | "postgresql"
                | "mysql"
                | "redis"
                | "rediss"
                | "mongodb"
                | "mongodb+srv"
                | "amqp"
                | "amqps"
                | "grpc"
                | "grpcs"
                | "ssh"
                | "git+ssh"
                | "sftp"
                | "ldap"
                | "ldaps"
        );
    }
    false
}

pub(in crate::rules::security) fn looks_like_url_or_proto_relative(s: &str) -> bool {
    let trimmed = s.trim();
    if let Some(scheme_pos) = trimmed.find("://") {
        let scheme = &trimmed[..scheme_pos];
        if !scheme.is_empty()
            && scheme.as_bytes()[0].is_ascii_alphabetic()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return true;
        }
    }
    trimmed.starts_with("//")
}

fn extract_scheme_and_authority_tail(url: &str) -> Option<(Option<&str>, &str)> {
    let trimmed = url.trim();
    if let Some(scheme_pos) = trimmed.find("://") {
        let scheme = &trimmed[..scheme_pos];
        if !scheme.is_empty()
            && scheme.as_bytes()[0].is_ascii_alphabetic()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return Some((Some(scheme), &trimmed[scheme_pos + 3..]));
        }
    }
    if let Some(after) = trimmed.strip_prefix("//") {
        if !after.is_empty() && !after.starts_with('/') {
            return Some((None, after));
        }
    }
    None
}

pub(in crate::rules::security) fn url_has_embedded_secret(
    url: &str,
    detected_literals: &mut Vec<String>,
) -> bool {
    let Some((scheme, after_scheme)) = extract_scheme_and_authority_tail(url) else {
        return false;
    };
    let mut found = false;
    let auth_end = after_scheme
        .find(|c: char| matches!(c, '/' | '?' | '#') || c.is_whitespace())
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    if let Some(at_pos) = authority.rfind('@') {
        let userinfo = &authority[..at_pos];
        if let Some((user, pass)) = userinfo.split_once(':') {
            let decoded_pass = percent_decode_utf8(pass);
            let decoded_user = percent_decode_utf8(user);
            if is_plaintext_secret_literal(&decoded_pass) {
                record_secret_literal(pass, detected_literals);
                record_secret_literal(&decoded_pass, detected_literals);
                found = true;
            } else if pass.is_empty() && is_plaintext_secret_literal(&decoded_user) {
                record_secret_literal(user, detected_literals);
                record_secret_literal(&decoded_user, detected_literals);
                found = true;
            }
        } else {
            let decoded_ui = percent_decode_utf8(userinfo);
            if is_plaintext_secret_literal(&decoded_ui) {
                let is_ssh_family = scheme.is_some_and(|s| {
                    s.eq_ignore_ascii_case("ssh")
                        || s.eq_ignore_ascii_case("git+ssh")
                        || s.eq_ignore_ascii_case("sftp")
                        || s.eq_ignore_ascii_case("scp")
                });
                let should_flag = if is_ssh_family {
                    has_known_provider_token_prefix(&decoded_ui)
                } else {
                    is_url_userinfo_token_like(&decoded_ui)
                };
                if should_flag {
                    record_secret_literal(userinfo, detected_literals);
                    record_secret_literal(&decoded_ui, detected_literals);
                    found = true;
                }
            }
        }
    }
    if url_query_or_fragment_has_secret(url, detected_literals) {
        found = true;
    }
    found
}

pub(in crate::rules::security) fn url_query_or_fragment_has_secret(
    url: &str,
    detected_literals: &mut Vec<String>,
) -> bool {
    let mut found = false;
    if let Some((_, query_and_frag)) = url.split_once('?') {
        let query = query_and_frag.split('#').next().unwrap_or(query_and_frag);
        if kv_pairs_have_secret(query, detected_literals) {
            found = true;
        }
    }
    if let Some((_, frag)) = url.split_once('#') {
        if kv_pairs_have_secret(frag, detected_literals) {
            found = true;
        }
    }
    found
}

fn kv_pairs_have_secret(segment: &str, detected_literals: &mut Vec<String>) -> bool {
    let mut found = false;
    for pair in segment.split(['&', ';']) {
        if let Some((k, v)) = pair.split_once('=') {
            let decoded_k = percent_decode_utf8(k);
            let clean_k = strip_array_brackets(&decoded_k);
            let clean_v = v.split_whitespace().next().unwrap_or(v);
            let decoded_v = percent_decode_utf8(clean_v);
            if is_secret_suspect_key(clean_k) && is_plaintext_secret_literal(&decoded_v) {
                record_secret_literal(clean_v, detected_literals);
                record_secret_literal(&decoded_v, detected_literals);
                found = true;
            }
        }
    }
    found
}

fn strip_array_brackets(key: &str) -> &str {
    let trimmed = key.trim();
    if let Some(open) = trimmed.find('[') {
        if trimmed.ends_with(']') {
            return &trimmed[..open];
        }
    }
    trimmed
}

pub(super) fn is_url_like_key(key: &str) -> bool {
    let segments = split_key_segments(key);
    segments
        .last()
        .is_some_and(|last| URL_KEY_SUFFIXES.contains(&last.as_str()))
}

/// Whole-segment + ASCII camelCase splitter: catches `apiKey`, `API_TOKEN`, `client_secret`,
/// `Proxy-Authorization`, plural `KEYS`/`TOKENS`, `:` delimiters; avoids substring FPs on
/// `MAX_TOKENS`, `TOKENIZERS_PARALLELISM`, `KEYBOARD_LAYOUT`, `BYPASS_CACHE`, `AUTHOR`.
pub(in crate::rules::security) fn is_secret_suspect_key(key: &str) -> bool {
    let segments = split_key_segments(key);
    if segments.is_empty() {
        return false;
    }
    let normalized_full = segments.join("_");
    if ALLOWLISTED_NON_SECRET_KEYS.contains(&normalized_full.as_str()) {
        return false;
    }
    segments.iter().any(|seg| {
        let trimmed = seg.trim_end_matches(|c: char| c.is_ascii_digit());
        if trimmed.is_empty() {
            return false;
        }
        SUSPECT_KEY_SEGMENTS.contains(&trimmed)
            || trimmed
                .strip_suffix('S')
                .is_some_and(|sing| SUSPECT_KEY_SEGMENTS.contains(&sing))
    })
}

fn split_key_segments(key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = key.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if matches!(ch, '_' | '-' | '.' | '/' | ' ' | ':' | '~') {
            if !cur.is_empty() {
                out.push(cur.to_ascii_uppercase());
                cur.clear();
            }
            continue;
        }
        if ch.is_ascii_uppercase() && idx > 0 && !cur.is_empty() {
            let prev_lower = chars[idx - 1].is_ascii_lowercase();
            let acronym_end = chars[idx - 1].is_ascii_uppercase()
                && idx + 1 < chars.len()
                && chars[idx + 1].is_ascii_lowercase();
            if prev_lower || acronym_end {
                out.push(cur.to_ascii_uppercase());
                cur.clear();
            }
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        out.push(cur.to_ascii_uppercase());
    }
    out
}

const MAX_SHELL_EXPANSION_DEPTH: usize = 32;

/// Checks if a config value is a plaintext secret literal (checking `${VAR:-default}` and `${VAR:+alt}`,
/// exempting pure env/file refs, Windows `%VAR%`, local file paths, bools, numbers, and placeholders).
pub(in crate::rules::security) fn is_plaintext_secret_literal(val: &str) -> bool {
    let mut current = val;
    let mut depth = 0usize;

    let candidate = loop {
        let trimmed = current.trim();
        if trimmed.is_empty() {
            return false;
        }
        let candidate = strip_auth_scheme_prefix(trimmed);
        if candidate.is_empty() {
            return false;
        }

        // OpenCode {env:...} and {file:...} pure indirection (must be a single closed brace span)
        if (candidate.starts_with("{env:") || candidate.starts_with("{file:"))
            && candidate.ends_with('}')
            && is_single_braced_span(candidate, 1)
        {
            let prefix_len = if candidate.starts_with("{file:") {
                6
            } else {
                5
            };
            let inner = &candidate[prefix_len..candidate.len() - 1];
            if !inner.is_empty() && !inner.bytes().any(|b| b.is_ascii_whitespace()) {
                return false;
            }
        }

        // Shell ${VAR}, ${VAR:-default}, ${VAR-default}, ${VAR:+alt}, ${VAR+alt}, ${VAR:=default}
        if candidate.starts_with("${")
            && candidate.ends_with('}')
            && is_single_braced_span(candidate, 2)
        {
            let inner = &candidate[2..candidate.len() - 1];
            if let Some(fallback) = extract_shell_expansion_value(inner) {
                if depth >= MAX_SHELL_EXPANSION_DEPTH {
                    return true;
                }
                depth += 1;
                current = fallback;
                continue;
            }
            if !inner.is_empty()
                && inner
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return false;
            }
        }

        break candidate;
    };

    // Pure $VAR reference
    if let Some(rest) = candidate.strip_prefix('$') {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return false;
        }
    }

    // Windows %VAR% env indirection
    if candidate.starts_with('%') && candidate.ends_with('%') && candidate.len() >= 3 {
        let inner = &candidate[1..candidate.len() - 1];
        if !inner.is_empty()
            && inner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && !inner.bytes().all(|b| b.is_ascii_digit())
        {
            return false;
        }
    }

    // Exempt booleans and pure numbers
    if matches!(
        candidate.to_ascii_lowercase().as_str(),
        "true" | "false" | "null" | "none"
    ) {
        return false;
    }
    if is_pure_number(candidate) {
        return false;
    }

    // Exempt local file paths (unless matching a known secret prefix)
    if is_local_file_path(candidate) {
        return false;
    }

    if is_r09b_placeholder_value(candidate) {
        return false;
    }

    true
}

fn is_single_braced_span(s: &str, open_len: usize) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() <= open_len {
        return false;
    }
    let mut depth = 1usize;
    let mut i = open_len;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1 == bytes.len();
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

const R09B_STRONG_PLACEHOLDER_WORDS: &[&str] = &[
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
    "enter",
    "put",
    "mock",
    "invalid",
    "demo",
];

const R09B_GENERIC_DOC_WORDS: &[&str] = &[
    "api", "key", "keys", "token", "tokens", "secret", "secrets", "pass", "password", "passwd",
    "pwd", "auth", "bearer", "client", "access", "refresh", "private", "project", "app", "service",
    "db", "database", "value", "val", "here", "me", "my", "for", "docs", "doc", "only", "id",
    "name", "string", "str", "var", "env", "prod", "dev", "local", "org", "user", "admin",
    "account",
];

/// Stricter whole-value R09b placeholder check:
/// - `<...>` only matches when the ENTIRE trimmed value is a single angle-bracket placeholder
///   (never `Prod<2026>Secret`, `>secret<`, `<tag>secret`, or `<a><b>`).
/// - Repeated `x`/`0` only matches when ALL alphanumeric characters are `x` (>=4) or `0` (>=6)
///   (never `ProdSecret00000099` or `MyxxxxPass2026`).
/// - Word placeholders only match when the ENTIRE value consists solely of safe placeholder
///   delimiters (`-`, `_`, ` `, `.`) plus known placeholder/doc words or trivial filler digits
///   (never `prod-sample-9f8e7d6c`, `your_real_prod_key_9f8e7d6c`, or `SampleDB#2024`).
fn is_r09b_placeholder_value(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return false;
    }

    // Whole-value single `<...>` placeholder (e.g. `<YOUR_API_KEY>`, `<secret>`, `<insert-token-here>`)
    if trimmed.starts_with('<') && trimmed.ends_with('>') && trimmed.len() >= 3 {
        let inner = &trimmed[1..trimmed.len() - 1];
        if !inner.contains('<') && !inner.contains('>') && !inner.trim().is_empty() {
            return true;
        }
    }

    let low = trimmed.to_ascii_lowercase();
    if !low
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b' ' | b'.'))
    {
        return false;
    }

    let alnum: Vec<u8> = low.bytes().filter(|b| b.is_ascii_alphanumeric()).collect();
    if (alnum.len() >= 4 && alnum.iter().all(|&b| b == b'x'))
        || (alnum.len() >= 6 && alnum.iter().all(|&b| b == b'0'))
    {
        return true;
    }

    let segments: Vec<&str> = low
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    if segments.is_empty() {
        return false;
    }

    let has_strong = segments.iter().any(|w| {
        if *w == "test" || *w == "your" {
            segments.len() >= 2
        } else {
            R09B_STRONG_PLACEHOLDER_WORDS.contains(w)
        }
    });
    if !has_strong {
        return false;
    }

    segments.iter().all(|w| {
        R09B_STRONG_PLACEHOLDER_WORDS.contains(w)
            || R09B_GENERIC_DOC_WORDS.contains(w)
            || is_trivial_placeholder_filler(w)
    })
}

fn is_trivial_placeholder_filler(seg: &str) -> bool {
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

fn strip_auth_scheme_prefix(trimmed: &str) -> &str {
    if let Some((scheme, rest)) = trimmed.split_once(char::is_whitespace) {
        if scheme.eq_ignore_ascii_case("bearer")
            || scheme.eq_ignore_ascii_case("basic")
            || scheme.eq_ignore_ascii_case("token")
        {
            return rest.trim();
        }
    }
    trimmed
}

fn extract_shell_expansion_value(inner: &str) -> Option<&str> {
    let bytes = inner.as_bytes();
    let mut name_end = 0usize;
    while name_end < bytes.len()
        && (bytes[name_end].is_ascii_alphanumeric() || bytes[name_end] == b'_')
    {
        name_end += 1;
    }
    if name_end == 0 || name_end >= bytes.len() {
        return None;
    }
    let tail = &inner[name_end..];
    for op in [":-", ":+", ":=", "-", "+", "="] {
        if let Some(val) = tail.strip_prefix(op) {
            return Some(val);
        }
    }
    None
}

fn is_pure_number(s: &str) -> bool {
    let body = s.strip_prefix(['+', '-']).unwrap_or(s);
    !body.is_empty()
        && body.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && body.bytes().filter(|&b| b == b'.').count() <= 1
}

const KNOWN_ABS_ROOT_DIRS: &[&str] = &[
    "etc",
    "var",
    "run",
    "home",
    "users",
    "opt",
    "tmp",
    "usr",
    "srv",
    "mnt",
    "root",
    "private",
    "library",
    "secrets",
    "vault",
    "certs",
    "config",
    "app",
    "workspace",
    "data",
];

fn is_plausible_path_segment(seg: &str) -> bool {
    if seg.is_empty() || seg == "." || seg == ".." {
        return true;
    }
    let bytes = seg.as_bytes();
    if bytes.len() >= 8 && bytes.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if bytes.len() >= 16 && bytes.iter().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let has_upper = bytes.iter().any(|b| b.is_ascii_uppercase());
    let has_lower = bytes.iter().any(|b| b.is_ascii_lowercase());
    let has_digit = bytes.iter().any(|b| b.is_ascii_digit());
    let has_underscore = bytes.contains(&b'_');
    if bytes.len() >= 12 && has_upper && !has_lower && (has_digit || has_underscore) {
        return false;
    }
    if bytes.len() >= 12 && has_upper && has_lower {
        if has_digit {
            return false;
        }
        let transitions = bytes
            .windows(2)
            .filter(|w| w[0].is_ascii_lowercase() != w[1].is_ascii_lowercase())
            .count();
        if transitions >= 4 {
            return false;
        }
    }
    true
}

fn is_local_file_path(s: &str) -> bool {
    if has_known_provider_token_prefix(s) {
        return false;
    }
    if s.contains('=')
        || s.contains('+')
        || s.contains("//")
        || s.contains("://")
        || s.ends_with('/')
        || s.ends_with('\\')
        || s.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let norm = s.replace('\\', "/");
    let has_ext = has_known_file_extension(&norm);

    // Windows drive-letter path (e.g. C:\secrets\key.pem)
    if norm.len() >= 3
        && norm.as_bytes()[0].is_ascii_alphabetic()
        && norm.as_bytes()[1] == b':'
        && norm.as_bytes()[2] == b'/'
    {
        let tail = &norm[3..];
        let segs: Vec<&str> = tail.split('/').filter(|p| !p.is_empty()).collect();
        return !segs.is_empty() && segs.iter().all(|p| is_plausible_path_segment(p));
    }

    if let Some(tail) = norm.strip_prefix("~/") {
        let segs: Vec<&str> = tail.split('/').filter(|p| !p.is_empty()).collect();
        if segs.is_empty() || !segs.iter().all(|p| is_plausible_path_segment(p)) {
            return false;
        }
        return has_ext || segs.len() >= 2 || segs[0].starts_with('.');
    }

    if let Some(tail) = norm.strip_prefix("./").or_else(|| norm.strip_prefix("../")) {
        let segs: Vec<&str> = tail.split('/').filter(|p| !p.is_empty()).collect();
        if segs.is_empty() || !segs.iter().all(|p| is_plausible_path_segment(p)) {
            return false;
        }
        return has_ext || segs.len() >= 2;
    }

    if let Some(tail) = norm.strip_prefix('/') {
        let segs: Vec<&str> = tail.split('/').filter(|p| !p.is_empty()).collect();
        if segs.is_empty() || !segs.iter().all(|p| is_plausible_path_segment(p)) {
            return false;
        }
        if has_ext {
            return true;
        }
        return segs.len() >= 2
            && KNOWN_ABS_ROOT_DIRS.contains(&segs[0].to_ascii_lowercase().as_str());
    }

    if norm.contains('/') && has_ext {
        let segs: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
        return segs.iter().all(|p| is_plausible_path_segment(p));
    }
    false
}

fn has_known_file_extension(s: &str) -> bool {
    let fname = s.rsplit('/').next().unwrap_or(s);
    let Some((_, ext)) = fname.rsplit_once('.') else {
        return false;
    };
    PATH_FILE_EXTENSIONS
        .iter()
        .any(|known| ext.eq_ignore_ascii_case(known))
}
