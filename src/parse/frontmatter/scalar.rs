use super::{YamlMode, YamlSubsetError};

pub(super) fn split_mapping_key(line: &str, allow_slash: bool) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b':' {
            let at_end = idx + 1 == bytes.len();
            let followed_by_ws = !at_end && matches!(bytes[idx + 1], b' ' | b'\t');
            if !at_end && !followed_by_ws {
                continue;
            }
            let key = &line[..idx];
            if is_valid_simple_key(key, allow_slash) {
                let rest = if at_end { "" } else { &line[idx + 1..] };
                return Some((key, rest));
            }
            return None;
        }
    }
    None
}

fn is_valid_simple_key(key: &str, allow_slash: bool) -> bool {
    if key.is_empty() {
        return false;
    }
    key.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.') || (allow_slash && b == b'/')
    })
}

pub(super) fn parse_flow_list(
    val: &str,
    following_lines: &[&str],
    line_no: usize,
    mode: YamlMode,
) -> Result<Vec<String>, YamlSubsetError> {
    if !val.starts_with('[') || !val.ends_with(']') {
        if following_lines.iter().any(|l| l.contains(']')) {
            return Err(YamlSubsetError::UnsupportedSubset {
                line: line_no,
                reason: "Multi-line flow list is outside the subset.".to_string(),
            });
        }
        return Err(YamlSubsetError::Malformed {
            line: line_no,
            reason: "Unclosed YAML flow list.".to_string(),
        });
    }
    let inner = val[1..val.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }

    let mut items = Vec::new();
    let mut start = 0usize;
    let bytes = inner.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut idx = 0usize;

    while idx < bytes.len() {
        let b = bytes[idx];
        if escaped {
            escaped = false;
            idx += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            idx += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                if bytes.get(idx + 1) == Some(&b'\'') {
                    idx += 2;
                    continue;
                }
                in_single = false;
            }
            idx += 1;
            continue;
        }

        if b >= 0x80 {
            idx += 1;
            continue;
        }
        let at_item_start = inner[start..idx].trim().is_empty();
        match b {
            b'"' if at_item_start => in_double = true,
            b'\'' if at_item_start => in_single = true,
            b'[' | b']' | b'{' | b'}' => {
                return Err(YamlSubsetError::UnsupportedSubset {
                    line: line_no,
                    reason: "Nested flow collections are outside the YAML subset.".to_string(),
                });
            }
            b',' => {
                let piece = inner[start..idx].trim();
                if piece.is_empty() {
                    if mode == YamlMode::StrictSubset {
                        return Err(YamlSubsetError::UnsupportedSubset {
                            line: line_no,
                            reason: "Empty flow sequence entry is outside the subset.".to_string(),
                        });
                    }
                    return Err(YamlSubsetError::Malformed {
                        line: line_no,
                        reason: "Empty item in YAML flow list.".to_string(),
                    });
                }
                items.push(parse_scalar_value(piece, following_lines, line_no, mode)?);
                start = idx + 1;
            }
            _ => {}
        }
        idx += 1;
    }

    if in_single || in_double {
        let q = if in_double { '"' } else { '\'' };
        if following_lines.iter().any(|l| l.contains(q)) {
            return Err(YamlSubsetError::UnsupportedSubset {
                line: line_no,
                reason: "Multi-line quoted string inside flow list is outside the subset."
                    .to_string(),
            });
        }
        return Err(YamlSubsetError::Malformed {
            line: line_no,
            reason: "Unclosed quote inside YAML flow list.".to_string(),
        });
    }
    let last = inner[start..].trim();
    if !last.is_empty() {
        items.push(parse_scalar_value(last, following_lines, line_no, mode)?);
    }
    Ok(items)
}

pub(super) fn parse_scalar_value(
    raw: &str,
    following_lines: &[&str],
    line_no: usize,
    mode: YamlMode,
) -> Result<String, YamlSubsetError> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    let first = raw.as_bytes()[0];
    if first == b'"' {
        return parse_double_quoted(raw, following_lines, line_no, mode);
    }
    if first == b'\'' {
        return parse_single_quoted(raw, following_lines, line_no, mode);
    }
    if matches!(
        first,
        b'&' | b'*' | b'!' | b'%' | b'@' | b'`' | b'{' | b'[' | b'?' | b','
    ) {
        return Err(YamlSubsetError::UnsupportedSubset {
            line: line_no,
            reason: "YAML anchor, alias, tag, or reserved indicator is outside the subset."
                .to_string(),
        });
    }
    if raw.contains(": ") || raw.ends_with(':') {
        return Err(YamlSubsetError::UnsupportedSubset {
            line: line_no,
            reason: "Colon inside plain scalar is outside the YAML subset.".to_string(),
        });
    }
    Ok(raw.trim_end().to_string())
}

fn parse_double_quoted(
    raw: &str,
    following_lines: &[&str],
    line_no: usize,
    mode: YamlMode,
) -> Result<String, YamlSubsetError> {
    let mut out = String::new();
    let mut chars = raw[1..].chars();
    let mut closed = false;
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                closed = true;
                break;
            }
            '\\' => {
                let Some(esc) = chars.next() else {
                    if following_lines.iter().any(|l| l.contains('"')) {
                        return Err(YamlSubsetError::UnsupportedSubset {
                            line: line_no,
                            reason:
                                "Multi-line escaped double-quoted string is outside the subset."
                                    .to_string(),
                        });
                    }
                    return Err(YamlSubsetError::Malformed {
                        line: line_no,
                        reason: "Unterminated escape in double-quoted YAML string.".to_string(),
                    });
                };
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '0' => out.push('\0'),
                    _ => {
                        return Err(YamlSubsetError::UnsupportedSubset {
                            line: line_no,
                            reason: "Extended YAML escape sequence outside subset.".to_string(),
                        });
                    }
                }
            }
            c => out.push(c),
        }
    }
    if !closed {
        if following_lines.iter().any(|l| l.contains('"')) {
            return Err(YamlSubsetError::UnsupportedSubset {
                line: line_no,
                reason: "Multi-line double-quoted YAML string is outside the subset.".to_string(),
            });
        }
        return Err(YamlSubsetError::Malformed {
            line: line_no,
            reason: "Unclosed double-quoted YAML string.".to_string(),
        });
    }
    let tail = chars.as_str().trim();
    if !tail.is_empty() {
        if mode == YamlMode::StrictSubset || tail.starts_with(':') {
            return Err(YamlSubsetError::UnsupportedSubset {
                line: line_no,
                reason: "Complex syntax following double-quoted scalar is outside the subset."
                    .to_string(),
            });
        }
        return Err(YamlSubsetError::Malformed {
            line: line_no,
            reason: "Unexpected trailing characters after closing double quote.".to_string(),
        });
    }
    Ok(out)
}

fn parse_single_quoted(
    raw: &str,
    following_lines: &[&str],
    line_no: usize,
    mode: YamlMode,
) -> Result<String, YamlSubsetError> {
    let mut out = String::new();
    let mut chars = raw[1..].chars().peekable();
    let mut closed = false;
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            if chars.peek() == Some(&'\'') {
                chars.next();
                out.push('\'');
            } else {
                closed = true;
                break;
            }
        } else {
            out.push(ch);
        }
    }
    if !closed {
        if following_lines.iter().any(|l| l.contains('\'')) {
            return Err(YamlSubsetError::UnsupportedSubset {
                line: line_no,
                reason: "Multi-line single-quoted YAML string is outside the subset.".to_string(),
            });
        }
        return Err(YamlSubsetError::Malformed {
            line: line_no,
            reason: "Unclosed single-quoted YAML string.".to_string(),
        });
    }
    let tail: String = chars.collect();
    let tail_trimmed = tail.trim();
    if !tail_trimmed.is_empty() {
        if mode == YamlMode::StrictSubset || tail_trimmed.starts_with(':') {
            return Err(YamlSubsetError::UnsupportedSubset {
                line: line_no,
                reason: "Complex syntax following single-quoted scalar is outside the subset."
                    .to_string(),
            });
        }
        return Err(YamlSubsetError::Malformed {
            line: line_no,
            reason: "Unexpected trailing characters after closing single quote.".to_string(),
        });
    }
    Ok(out)
}

/// Strips trailing YAML `# comment` respecting leading quoted scalars & flow collections,
/// without letting mid-word apostrophes (`don't`) or quotes inside plain scalars swallow comments.
pub(super) fn strip_inline_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return s;
    }

    // Leading double-quoted scalar: scan to closing quote, then look for `#` comment
    if bytes[0] == b'"' {
        let mut idx = 1usize;
        let mut escaped = false;
        while idx < bytes.len() {
            if escaped {
                escaped = false;
                idx += 1;
                continue;
            }
            if bytes[idx] == b'\\' {
                escaped = true;
            } else if bytes[idx] == b'"' {
                idx += 1;
                break;
            }
            idx += 1;
        }
        return strip_comment_after(s, idx);
    }

    // Leading single-quoted scalar: scan to closing non-escaped `'`, then look for `#` comment
    if bytes[0] == b'\'' {
        let mut idx = 1usize;
        while idx < bytes.len() {
            if bytes[idx] == b'\'' {
                if bytes.get(idx + 1) == Some(&b'\'') {
                    idx += 2;
                    continue;
                }
                idx += 1;
                break;
            }
            idx += 1;
        }
        return strip_comment_after(s, idx);
    }

    // Flow collection `[...]` or `{...}`: only enter quoted string right after delimiter/ws
    if bytes[0] == b'[' || bytes[0] == b'{' {
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        let mut idx = 0usize;
        while idx < bytes.len() {
            let b = bytes[idx];
            if escaped {
                escaped = false;
                idx += 1;
                continue;
            }
            if in_double {
                if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_double = false;
                }
                idx += 1;
                continue;
            }
            if in_single {
                if b == b'\'' {
                    if bytes.get(idx + 1) == Some(&b'\'') {
                        idx += 2;
                        continue;
                    }
                    in_single = false;
                }
                idx += 1;
                continue;
            }
            let prev_is_delim =
                idx > 0 && matches!(bytes[idx - 1], b'[' | b'{' | b',' | b':' | b' ' | b'\t');
            match b {
                b'"' if prev_is_delim => in_double = true,
                b'\'' if prev_is_delim => in_single = true,
                b'#' if idx == 0 || matches!(bytes[idx - 1], b' ' | b'\t') => {
                    return s[..idx].trim_end();
                }
                _ => {}
            }
            idx += 1;
        }
        return s.trim_end();
    }

    // Plain scalar (or block header): quotes mid-scalar are literal, never comment shields!
    strip_comment_after(s, 0)
}

fn strip_comment_after(s: &str, start: usize) -> &str {
    let bytes = s.as_bytes();
    for idx in start..bytes.len() {
        if bytes[idx] == b'#' && (idx == 0 || matches!(bytes[idx - 1], b' ' | b'\t')) {
            return s[..idx].trim_end();
        }
    }
    s.trim_end()
}
