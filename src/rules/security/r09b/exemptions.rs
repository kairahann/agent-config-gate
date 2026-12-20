use crate::model::LoadedFile;
use crate::parse::json::JsonNode;

/// Claude Code writes a few top-level metadata strings into ~/.claude.json whose
/// names contain KEY or TOKEN but which are never credentials. Exempt only those
/// exact top-level scalar string fields in that user-state file; nested values,
/// case variants, and all other credential fields must still be reported.
pub(super) fn is_non_secret_claude_state_string(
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
    if !claude_home_state_file || file.layer != crate::model::Layer::User {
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

pub(super) fn json_pointer_escape(token: &str) -> String {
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
pub(super) fn is_opencode_local_provider_placeholder(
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
