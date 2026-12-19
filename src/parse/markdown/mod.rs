mod extract;

use std::collections::{BTreeMap, BTreeSet};

use crate::model::ByteSpan;

pub(crate) use extract::percent_decode_utf8;
use extract::{
    extract_claude_imports, extract_links_and_includes, extract_slash_invocations, extract_urls,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FencedSpan {
    pub start_line: usize,
    pub end_line: usize,
    pub start_byte: usize,
    pub end_byte: usize,
    pub closed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncludeRef {
    pub label: String,
    pub target: String,
    pub line: usize,
    pub col: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRef {
    pub target: String,
    pub line: usize,
    pub col: usize,
    pub raw_char_len: usize,
    pub byte_span: ByteSpan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlashRef {
    pub name: String,
    pub line: usize,
    pub col: usize,
    pub byte_span: ByteSpan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlRef {
    pub sanitized: String,
    pub line: usize,
    pub col: usize,
    pub byte_span: ByteSpan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuppressionSpan {
    pub start_line: usize,
    pub end_line: usize,
    pub rules: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct MarkdownScan {
    pub fenced_blocks: Vec<FencedSpan>,
    pub indented_code_lines: BTreeSet<usize>,
    pub inline_code_spans: Vec<ByteSpan>,
    pub html_comments: Vec<ByteSpan>,
    pub suppressions: Vec<SuppressionSpan>,
    pub r09_suppression_attempts: Vec<(usize, usize)>,
    pub unclosed_ignore_blocks: Vec<usize>,
    pub antigravity_includes: Vec<IncludeRef>,
    pub claude_imports: Vec<IncludeRef>,
    pub markdown_links: Vec<LinkRef>,
    pub slash_invocations: Vec<SlashRef>,
    pub urls: Vec<UrlRef>,
    pub bullet_count: usize,
    pub line_byte_ranges: Vec<ByteSpan>,
}

impl MarkdownScan {
    /// True only if byte offset falls inside a PROPERLY CLOSED fenced code block.
    pub fn is_in_closed_fence(&self, byte_offset: usize) -> bool {
        let idx = self
            .fenced_blocks
            .partition_point(|f| f.start_byte <= byte_offset);
        if idx == 0 {
            return false;
        }
        let f = &self.fenced_blocks[idx - 1];
        f.closed && byte_offset >= f.start_byte && byte_offset < f.end_byte
    }

    pub fn is_in_any_fence_line(&self, line_no: usize) -> bool {
        let idx = self
            .fenced_blocks
            .partition_point(|f| f.start_line <= line_no);
        if idx == 0 {
            return false;
        }
        let f = &self.fenced_blocks[idx - 1];
        line_no >= f.start_line && line_no <= f.end_line
    }

    pub fn is_in_inline_code(&self, byte_offset: usize) -> bool {
        in_spans(byte_offset, &self.inline_code_spans)
    }
}

/// O(1) column mapper for a single line (zero allocations for ASCII lines).
pub(super) struct LineCols {
    char_prefix: Option<Vec<usize>>,
}

impl LineCols {
    fn new(line: &str) -> Self {
        if line.is_ascii() {
            return Self { char_prefix: None };
        }
        let mut prefix = vec![0usize; line.len() + 1];
        let mut count = 0usize;
        for (idx, ch) in line.char_indices() {
            let end = idx + ch.len_utf8();
            for slot in &mut prefix[idx..end] {
                *slot = count;
            }
            count += 1;
        }
        prefix[line.len()] = count;
        Self {
            char_prefix: Some(prefix),
        }
    }

    #[inline]
    pub(super) fn col_at(&self, byte_pos: usize) -> usize {
        match &self.char_prefix {
            None => byte_pos + 1,
            Some(p) => p[byte_pos.min(p.len().saturating_sub(1))] + 1,
        }
    }
}

/// Strips `userinfo@`, `?query`, and `#fragment` from any `<scheme>://` or `//user@host` URL immediately (P0-3).
pub fn sanitize_url(raw: &str) -> String {
    let trimmed = raw.trim_end_matches(['.', ',', ';', ')', ']', '>', '"', '\'']);
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    if let Some(scheme_pos) = without_query.find("://") {
        let scheme = &without_query[..scheme_pos + 3];
        let after_scheme = &without_query[scheme_pos + 3..];
        let authority_end = after_scheme.find('/').unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        let path = &after_scheme[authority_end..];
        let clean_authority = match authority.rfind('@') {
            Some(at_pos) => &authority[at_pos + 1..],
            None => authority,
        };
        return format!("{scheme}{clean_authority}{path}");
    }
    if let Some(after_slashes) = without_query.strip_prefix("//") {
        let authority_end = after_slashes.find('/').unwrap_or(after_slashes.len());
        let authority = &after_slashes[..authority_end];
        let path = &after_slashes[authority_end..];
        if let Some(at_pos) = authority.rfind('@') {
            return format!("//{}{path}", &authority[at_pos + 1..]);
        }
    }
    without_query.to_string()
}

/// Single-pass linear-time Markdown scanner over LF-normalized UTF-8 text.
pub fn scan_markdown(text: &str, fm_end_line: usize) -> MarkdownScan {
    let mut scan = MarkdownScan::default();
    let total_lines = text.bytes().filter(|&b| b == b'\n').count() + 1;
    let mut byte_cursor = 0usize;

    let mut active_fence: Option<(char, usize, usize, usize)> = None;
    let mut in_html_comment = false;
    let mut comment_start_byte = 0usize;
    let mut pending_next_line_ignore: Option<Vec<String>> = None;
    let mut open_ignore_block: Option<(usize, Vec<String>)> = None;

    for (idx, line) in text.split('\n').enumerate() {
        let line_no = idx + 1;
        let line_start = byte_cursor;
        let line_end = line_start + line.len();
        scan.line_byte_ranges.push(ByteSpan {
            start: line_start,
            end: line_end,
        });
        byte_cursor = (line_end + 1).min(text.len());

        // P0-7: Skip YAML frontmatter lines BEFORE fence/comment/acg-ignore state.
        if fm_end_line > 0 && line_no <= fm_end_line {
            continue;
        }

        if let Some((fch, fcount, fstart_line, fstart_byte)) = active_fence {
            if is_closing_fence(line, fch, fcount) {
                scan.fenced_blocks.push(FencedSpan {
                    start_line: fstart_line,
                    end_line: line_no,
                    start_byte: fstart_byte,
                    end_byte: line_end,
                    closed: true,
                });
                active_fence = None;
            }
            continue;
        }

        if !in_html_comment {
            if let Some((fch, fcount)) = parse_opening_fence(line) {
                active_fence = Some((fch, fcount, line_no, line_start));
                continue;
            }
            // Check 4-space / tab indented code BEFORE HTML comments
            if line.starts_with("    ") || line.starts_with('\t') {
                scan.indented_code_lines.insert(line_no);
                continue;
            }
        }

        let cols = LineCols::new(line);
        let mut new_pending_ignore: Option<Vec<String>> = None;
        let visible_segments = segment_line_html_comments(
            line,
            line_no,
            line_start,
            fm_end_line,
            total_lines,
            &cols,
            &mut in_html_comment,
            &mut comment_start_byte,
            &mut new_pending_ignore,
            &mut open_ignore_block,
            &mut scan,
        );

        let has_visible_text = visible_segments
            .iter()
            .any(|&(s, e)| !line[s..e].trim().is_empty());

        if has_visible_text {
            if let Some(rules) = pending_next_line_ignore.take() {
                scan.suppressions.push(SuppressionSpan {
                    start_line: line_no,
                    end_line: line_no,
                    rules,
                });
            }
        }
        if let Some(rules) = new_pending_ignore {
            pending_next_line_ignore = Some(rules);
        }

        if !has_visible_text {
            continue;
        }

        if let Some(&(first_s, first_e)) = visible_segments
            .iter()
            .find(|&&(s, e)| !line[s..e].trim().is_empty())
        {
            if is_bullet_or_numbered(&line[first_s..first_e]) {
                scan.bullet_count += 1;
            }
        }

        for (seg_start, seg_end) in visible_segments {
            let seg = &line[seg_start..seg_end];
            if seg.trim().is_empty() {
                continue;
            }
            let seg_byte_base = line_start + seg_start;
            let inline_spans = find_inline_code_spans(seg, seg_byte_base);
            scan.inline_code_spans.extend_from_slice(&inline_spans);

            extract_urls(
                seg,
                seg_start,
                line_no,
                seg_byte_base,
                &cols,
                &inline_spans,
                &mut scan.urls,
            );
            extract_links_and_includes(
                seg,
                seg_start,
                line_no,
                seg_byte_base,
                &cols,
                &inline_spans,
                &mut scan.antigravity_includes,
                &mut scan.markdown_links,
            );
            extract_claude_imports(
                seg,
                seg_start,
                line_no,
                seg_byte_base,
                &cols,
                &inline_spans,
                &mut scan.claude_imports,
            );
            extract_slash_invocations(
                seg,
                seg_start,
                line_no,
                seg_byte_base,
                &cols,
                &inline_spans,
                &mut scan.slash_invocations,
            );
        }
    }

    if in_html_comment {
        scan.html_comments.push(ByteSpan {
            start: comment_start_byte,
            end: text.len(),
        });
    }

    if let Some((_, _, fstart_line, fstart_byte)) = active_fence {
        scan.fenced_blocks.push(FencedSpan {
            start_line: fstart_line,
            end_line: total_lines,
            start_byte: fstart_byte,
            end_byte: text.len(),
            closed: false,
        });
    }

    if let Some((start_line, rules)) = open_ignore_block {
        scan.unclosed_ignore_blocks.push(start_line);
        scan.suppressions.push(SuppressionSpan {
            start_line,
            end_line: total_lines,
            rules,
        });
    }

    scan
}

#[allow(clippy::too_many_arguments)]
fn segment_line_html_comments(
    line: &str,
    line_no: usize,
    line_start: usize,
    fm_end_line: usize,
    total_lines: usize,
    cols: &LineCols,
    in_html_comment: &mut bool,
    comment_start_byte: &mut usize,
    new_pending_ignore: &mut Option<Vec<String>>,
    open_ignore_block: &mut Option<(usize, Vec<String>)>,
    scan: &mut MarkdownScan,
) -> Vec<(usize, usize)> {
    let mut visible = Vec::new();
    let mut pos = 0usize;

    if !*in_html_comment && !line.contains("<!--") {
        visible.push((0, line.len()));
        return visible;
    }

    let pre_inline = if !*in_html_comment && line.contains('`') {
        find_inline_code_spans(line, 0)
    } else {
        Vec::new()
    };

    while pos <= line.len() {
        if *in_html_comment {
            if let Some(end_rel) = line[pos..].find("-->") {
                let close_end = pos + end_rel + 3;
                scan.html_comments.push(ByteSpan {
                    start: *comment_start_byte,
                    end: line_start + close_end,
                });
                *in_html_comment = false;
                pos = close_end;
                if pos == line.len() {
                    break;
                }
            } else {
                break;
            }
        } else {
            let mut search = pos;
            let mut found_open: Option<usize> = None;
            while let Some(rel) = line[search..].find("<!--") {
                let candidate = search + rel;
                if !in_spans(candidate, &pre_inline) {
                    found_open = Some(candidate);
                    break;
                }
                search = candidate + 4;
            }

            let Some(c_pos) = found_open else {
                if pos < line.len() {
                    visible.push((pos, line.len()));
                }
                break;
            };

            if c_pos > pos {
                visible.push((pos, c_pos));
            }
            if let Some(end_rel) = line[c_pos + 4..].find("-->") {
                let body = line[c_pos + 4..c_pos + 4 + end_rel].trim();
                let col = cols.col_at(c_pos);
                let close_end = c_pos + 4 + end_rel + 3;
                scan.html_comments.push(ByteSpan {
                    start: line_start + c_pos,
                    end: line_start + close_end,
                });
                handle_ignore_directive(
                    body,
                    line_no,
                    col,
                    fm_end_line,
                    total_lines,
                    new_pending_ignore,
                    open_ignore_block,
                    scan,
                );
                pos = close_end;
                if pos == line.len() {
                    break;
                }
            } else {
                *in_html_comment = true;
                *comment_start_byte = line_start + c_pos;
                break;
            }
        }
    }

    visible
}

fn parse_opening_fence(line: &str) -> Option<(char, usize)> {
    let trimmed = line.trim_start_matches(' ');
    let leading = line.len() - trimmed.len();
    if leading > 3 {
        return None;
    }
    let ch = trimmed.chars().next()?;
    if ch != '`' && ch != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == ch).count();
    if count < 3 {
        return None;
    }
    let info = &trimmed[count..];
    if ch == '`' && info.contains('`') {
        return None;
    }
    Some((ch, count))
}

fn is_closing_fence(line: &str, ch: char, min_count: usize) -> bool {
    let trimmed = line.trim_start_matches(' ');
    let leading = line.len() - trimmed.len();
    if leading > 3 {
        return false;
    }
    let count = trimmed.chars().take_while(|&c| c == ch).count();
    count >= min_count && trimmed[count..].trim().is_empty()
}

#[allow(clippy::too_many_arguments)]
fn handle_ignore_directive(
    body: &str,
    line_no: usize,
    col: usize,
    fm_end_line: usize,
    total_lines: usize,
    pending_next: &mut Option<Vec<String>>,
    open_block: &mut Option<(usize, Vec<String>)>,
    scan: &mut MarkdownScan,
) {
    if let Some(after_end) = body.strip_prefix("acg-ignore-end") {
        if after_end.is_empty() || after_end.starts_with([' ', '\t']) {
            if let Some((start_line, rules)) = open_block.take() {
                scan.suppressions.push(SuppressionSpan {
                    start_line,
                    end_line: line_no,
                    rules,
                });
            }
            return;
        }
    }

    let (kind, rest) = if let Some(r) = strip_directive_keyword(body, "acg-ignore-start") {
        ("start", r)
    } else if let Some(r) = strip_directive_keyword(body, "acg-ignore-file") {
        ("file", r)
    } else if let Some(r) = strip_directive_keyword(body, "acg-ignore") {
        ("next", r)
    } else {
        return;
    };

    let mut allowed_rules = Vec::new();
    let mut attempted_r09 = false;
    for tok in rest.split([',', ' ', '\t']).filter(|t| !t.is_empty()) {
        let norm = normalize_rule_token(tok);
        if norm.is_empty() {
            continue;
        }
        let up = norm.to_ascii_uppercase();
        if up == "R09" || up.starts_with("R09") {
            attempted_r09 = true;
        } else {
            allowed_rules.push(norm);
        }
    }

    if attempted_r09 {
        scan.r09_suppression_attempts.push((line_no, col));
    }
    if allowed_rules.is_empty() {
        return;
    }

    match kind {
        "next" => *pending_next = Some(allowed_rules),
        "start" => *open_block = Some((line_no, allowed_rules)),
        "file" if line_no <= fm_end_line + 5 => {
            scan.suppressions.push(SuppressionSpan {
                start_line: 1,
                end_line: total_lines,
                rules: allowed_rules,
            });
        }
        _ => {}
    }
}

fn strip_directive_keyword<'a>(body: &'a str, kw: &str) -> Option<&'a str> {
    let rest = body.strip_prefix(kw)?;
    if rest.is_empty() || rest.starts_with([' ', '\t', ':']) {
        Some(rest.trim_start_matches(':'))
    } else {
        None
    }
}

fn normalize_rule_token(tok: &str) -> String {
    let t = tok.trim_matches(':');
    let up = t.to_ascii_uppercase();
    if up.len() == 4
        && up.starts_with('R')
        && up.as_bytes()[1].is_ascii_digit()
        && up.as_bytes()[2].is_ascii_digit()
        && up.as_bytes()[3].is_ascii_alphabetic()
    {
        format!(
            "{}{}",
            &up[..3],
            (up.as_bytes()[3] as char).to_ascii_lowercase()
        )
    } else {
        up
    }
}

fn is_bullet_or_numbered(line: &str) -> bool {
    let t = line.trim_start();
    if t.starts_with("- ") || t.starts_with("* ") || t.starts_with("+ ") {
        return true;
    }
    let digits = t.bytes().take_while(|b| b.is_ascii_digit()).count();
    digits > 0 && t[digits..].starts_with(". ")
}

/// Linear-time O(n) backtick run indexer for inline code spans.
fn find_inline_code_spans(seg: &str, base_byte: usize) -> Vec<ByteSpan> {
    let bytes = seg.as_bytes();
    if !bytes.contains(&b'`') {
        return Vec::new();
    }

    let mut runs: Vec<(usize, usize)> = Vec::new();
    let mut by_len: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            let len = i - start;
            let run_idx = runs.len();
            runs.push((start, len));
            by_len.entry(len).or_default().push(run_idx);
        } else {
            i += 1;
        }
    }

    let mut cursors: BTreeMap<usize, usize> = BTreeMap::new();
    let mut spans = Vec::new();
    let mut r_idx = 0usize;
    while r_idx < runs.len() {
        let (start, len) = runs[r_idx];
        let indices = &by_len[&len];
        let cur = cursors.entry(len).or_insert(0);
        while *cur < indices.len() && indices[*cur] <= r_idx {
            *cur += 1;
        }
        if *cur < indices.len() {
            let close_r_idx = indices[*cur];
            let (close_start, close_len) = runs[close_r_idx];
            spans.push(ByteSpan {
                start: base_byte + start,
                end: base_byte + close_start + close_len,
            });
            *cur += 1;
            r_idx = close_r_idx + 1;
        } else {
            r_idx += 1;
        }
    }
    spans
}

pub(super) fn in_spans(offset: usize, spans: &[ByteSpan]) -> bool {
    spans
        .binary_search_by(|sp| {
            if offset < sp.start {
                std::cmp::Ordering::Greater
            } else if offset >= sp.end {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}
