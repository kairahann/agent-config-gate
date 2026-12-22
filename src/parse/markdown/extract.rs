use crate::model::ByteSpan;

use super::{in_spans, sanitize_url, IncludeRef, LineCols, LinkRef, SlashRef, UrlRef};

pub(super) fn extract_urls(
    seg: &str,
    seg_offset: usize,
    line_no: usize,
    base_byte: usize,
    cols: &LineCols,
    inline_spans: &[ByteSpan],
    out: &mut Vec<UrlRef>,
) {
    let mut search = 0usize;
    while search < seg.len() {
        let Some(rel) = seg[search..].find("://") else {
            break;
        };
        let sep = search + rel;
        let scheme_start = find_url_scheme_start(seg, sep);
        if let Some(start) = scheme_start {
            let scheme = &seg[start..sep];
            if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
                let mut end = sep + 3;
                for (off, ch) in seg[sep + 3..].char_indices() {
                    if ch.is_whitespace() || matches!(ch, ')' | ']' | '>' | '"' | '\'') {
                        break;
                    }
                    end = sep + 3 + off + ch.len_utf8();
                }
                if !in_spans(base_byte + start, inline_spans) && end > sep + 3 {
                    let raw = &seg[start..end];
                    out.push(UrlRef {
                        sanitized: sanitize_url(raw),
                        line: line_no,
                        col: cols.col_at(seg_offset + start),
                        byte_span: ByteSpan {
                            start: base_byte + start,
                            end: base_byte + end,
                        },
                    });
                }
                search = end.max(sep + 3);
                continue;
            }
        }
        search = sep + 3;
    }
}

fn find_url_scheme_start(s: &str, sep: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut start = sep;
    while start > 0 {
        let b = bytes[start - 1];
        if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
            start -= 1;
        } else {
            break;
        }
    }
    if start < sep && bytes[start].is_ascii_alphabetic() {
        Some(start)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn extract_links_and_includes(
    seg: &str,
    seg_offset: usize,
    line_no: usize,
    base_byte: usize,
    cols: &LineCols,
    inline_spans: &[ByteSpan],
    includes: &mut Vec<IncludeRef>,
    links: &mut Vec<LinkRef>,
) {
    let bytes = seg.as_bytes();
    let mut i = 0usize;
    let mut cached_close_br: Option<usize> = None;
    let mut cached_close_par: Option<usize> = None;

    while i < bytes.len() {
        if bytes[i] == b'[' && !in_spans(base_byte + i, inline_spans) {
            let is_ag_include = i > 0 && bytes[i - 1] == b'@';
            let label_end = match cached_close_br {
                Some(pos) if pos > i => pos,
                _ => match seg[i + 1..].find(']') {
                    Some(rel) => {
                        let pos = i + 1 + rel;
                        cached_close_br = Some(pos);
                        pos
                    }
                    None => break,
                },
            };

            if bytes.get(label_end + 1) == Some(&b'(') {
                let open_par_content = label_end + 2;
                let target_end = match cached_close_par {
                    Some(pos) if pos >= open_par_content => pos,
                    _ => match seg[open_par_content..].find(')') {
                        Some(rel) => {
                            let pos = open_par_content + rel;
                            cached_close_par = Some(pos);
                            pos
                        }
                        None => break,
                    },
                };

                let label = &seg[i + 1..label_end];
                let inner = &seg[open_par_content..target_end];
                let (raw_target, rel_t_start, rel_t_end) = parse_link_destination(inner);
                let actual_start = open_par_content + rel_t_start;
                let actual_end = open_par_content + rel_t_end;

                if is_ag_include {
                    if !raw_target.is_empty() {
                        let decoded = if has_uri_scheme_or_protocol_rel(raw_target) {
                            raw_target.to_string()
                        } else {
                            percent_decode_utf8(raw_target)
                        };
                        includes.push(IncludeRef {
                            label: label.to_string(),
                            target: decoded,
                            line: line_no,
                            col: cols.col_at(seg_offset + i),
                        });
                    }
                } else if !raw_target.is_empty()
                    && !raw_target.starts_with('#')
                    && !has_uri_scheme_or_protocol_rel(raw_target)
                {
                    let no_frag = raw_target.split('#').next().unwrap_or(raw_target);
                    let no_query = no_frag.split('?').next().unwrap_or(no_frag);
                    if !no_query.is_empty() {
                        links.push(LinkRef {
                            target: percent_decode_utf8(no_query),
                            line: line_no,
                            col: cols.col_at(seg_offset + actual_start),
                            raw_char_len: no_query.chars().count(),
                            byte_span: ByteSpan {
                                start: base_byte + actual_start,
                                end: base_byte + actual_end,
                            },
                        });
                    }
                }
                i = target_end + 1;
                continue;
            }
        }
        i += 1;
    }
}

fn parse_link_destination(inner: &str) -> (&str, usize, usize) {
    let bytes = inner.as_bytes();
    let mut start = 0usize;
    while start < bytes.len() && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    if start >= bytes.len() {
        return ("", start, start);
    }
    if bytes[start] == b'<' {
        if let Some(gt_rel) = inner[start + 1..].find('>') {
            let content_start = start + 1;
            let content_end = content_start + gt_rel;
            return (
                &inner[content_start..content_end],
                content_start,
                content_end,
            );
        }
    }
    let mut end = start;
    while end < bytes.len() && !bytes[end].is_ascii_whitespace() {
        end += 1;
    }
    (&inner[start..end], start, end)
}

fn has_uri_scheme_or_protocol_rel(target: &str) -> bool {
    if target.starts_with("//") {
        return true;
    }
    let Some(colon) = target.find(':') else {
        return false;
    };
    if colon < 2 {
        return false;
    }
    let scheme = &target[..colon];
    scheme.as_bytes()[0].is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

pub(crate) fn percent_decode_utf8(input: &str) -> String {
    if !input.contains('%') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let run_start = i;
            let mut decoded_bytes = Vec::new();
            while i + 2 < bytes.len() && bytes[i] == b'%' {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    decoded_bytes.push((hi << 4) | lo);
                    i += 3;
                } else {
                    break;
                }
            }
            if !decoded_bytes.is_empty() {
                if let Ok(valid) = std::str::from_utf8(&decoded_bytes) {
                    out.push_str(valid);
                } else {
                    out.push_str(&input[run_start..i]);
                }
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(super) fn extract_claude_imports(
    seg: &str,
    seg_offset: usize,
    line_no: usize,
    base_byte: usize,
    cols: &LineCols,
    inline_spans: &[ByteSpan],
    out: &mut Vec<IncludeRef>,
) {
    let bytes = seg.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'@' && !in_spans(base_byte + i, inline_spans) {
            let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b'(';
            if prev_ok && bytes.get(i + 1) != Some(&b'[') {
                let start = i + 1;
                let rest = &seg[start..];
                let rest_bytes = rest.as_bytes();
                let is_remote = rest_bytes
                    .get(..7)
                    .is_some_and(|b| b.eq_ignore_ascii_case(b"http://"))
                    || rest_bytes
                        .get(..8)
                        .is_some_and(|b| b.eq_ignore_ascii_case(b"https://"));
                let mut end = start;
                if is_remote {
                    for (off, ch) in rest.char_indices() {
                        if ch.is_whitespace() || matches!(ch, ')' | ']' | '>' | '"' | '\'') {
                            break;
                        }
                        end = start + off + ch.len_utf8();
                    }
                    let candidate =
                        seg[start..end].trim_end_matches(['.', ',', ';', ':', ')', ']', '>']);
                    if !candidate.is_empty() {
                        out.push(IncludeRef {
                            label: candidate.to_string(),
                            target: candidate.to_string(),
                            line: line_no,
                            col: cols.col_at(seg_offset + i),
                        });
                    }
                } else {
                    let mut buf = String::new();
                    while end < bytes.len() {
                        let b = bytes[end];
                        if b == b'\\' && bytes.get(end + 1) == Some(&b' ') {
                            buf.push(' ');
                            end += 2;
                        } else if b.is_ascii_alphanumeric()
                            || matches!(b, b'.' | b'/' | b'_' | b'-' | b'~')
                        {
                            buf.push(b as char);
                            end += 1;
                        } else {
                            break;
                        }
                    }
                    let candidate = buf.trim_end_matches(['.', ',', ';', ':', ' ']);
                    if candidate.contains('.') || candidate.contains('/') {
                        out.push(IncludeRef {
                            label: candidate.to_string(),
                            target: candidate.to_string(),
                            line: line_no,
                            col: cols.col_at(seg_offset + i),
                        });
                    }
                }
                i = end.max(i + 1);
                continue;
            }
        }
        i += 1;
    }
}

pub(super) fn extract_slash_invocations(
    seg: &str,
    seg_offset: usize,
    line_no: usize,
    base_byte: usize,
    cols: &LineCols,
    inline_spans: &[ByteSpan],
    out: &mut Vec<SlashRef>,
) {
    let bytes = seg.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && !in_spans(base_byte + i, inline_spans) {
            let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace();
            if !prev_ok {
                i += 1;
                continue;
            }
            let before = seg[..i].trim_end();
            if !has_explicit_slash_context(before) {
                i += 1;
                continue;
            }
            let start = i + 1;
            let mut end = start;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'-' | b'_'))
            {
                end += 1;
            }
            if end == start || bytes.get(end) == Some(&b'/') {
                i = end.max(i + 1);
                continue;
            }
            let name = &seg[start..end];
            if !is_unix_root_dir_name(name) {
                out.push(SlashRef {
                    name: name.to_string(),
                    line: line_no,
                    col: cols.col_at(seg_offset + i),
                    byte_span: ByteSpan {
                        start: base_byte + i,
                        end: base_byte + end,
                    },
                });
            }
            i = end;
            continue;
        }
        i += 1;
    }

    // Explicit-context backticked `/cmd` (e.g. `Run `/deploy` now` or `- `/deploy``)
    for sp in inline_spans {
        if sp.start < base_byte || sp.end > base_byte + seg.len() {
            continue;
        }
        let rel_start = sp.start - base_byte;
        let rel_end = sp.end - base_byte;
        let raw_span = &seg[rel_start..rel_end];
        let trimmed_ticks = raw_span.trim_matches('`').trim();
        let Some(cmd_name) = trimmed_ticks.strip_prefix('/') else {
            continue;
        };
        if cmd_name.is_empty()
            || !cmd_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || is_unix_root_dir_name(cmd_name)
        {
            continue;
        }
        let before = seg[..rel_start].trim_end();
        if has_explicit_slash_context(before) {
            let slash_offset = raw_span.find('/').unwrap_or(0);
            out.push(SlashRef {
                name: cmd_name.to_string(),
                line: line_no,
                col: cols.col_at(seg_offset + rel_start + slash_offset),
                byte_span: *sp,
            });
        }
    }
}

fn has_explicit_slash_context(before: &str) -> bool {
    let last_word = before.split_whitespace().next_back().unwrap_or("");
    if matches!(
        last_word,
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
    ) {
        return false;
    }
    if before.is_empty()
        || before.ends_with(':')
        || matches!(before, "-" | "*" | "+")
        || is_numbered_list_prefix(before)
    {
        return true;
    }
    matches!(
        last_word.to_ascii_lowercase().as_str(),
        "run" | "invoke" | "use" | "call" | "execute" | "type" | "command" | "with"
    )
}

fn is_numbered_list_prefix(s: &str) -> bool {
    let t = s.trim_start();
    let digits = t.bytes().take_while(|b| b.is_ascii_digit()).count();
    digits > 0 && (t[digits..] == *"." || t[digits..] == *")")
}

fn is_unix_root_dir_name(name: &str) -> bool {
    matches!(
        name,
        "tmp" | "etc" | "var" | "usr" | "bin" | "dev" | "opt" | "proc" | "sys" | "home"
    )
}
