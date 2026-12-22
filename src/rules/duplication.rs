use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::model::{
    ByteSpan, Category, ContextIr, Finding, FrontmatterState, Layer, LoadedFile, Range,
    RelatedLocation, Runtime, SavingsScope, Severity,
};
use crate::rules::cache::RuleParseCache;
use crate::rules::make_fingerprint;

const MIN_DUP_LINE_BYTES: usize = 25;

struct LineOccurrence<'a> {
    file: &'a str,
    layer: Layer,
    line_no: usize,
    raw_len: u64,
    char_len: usize,
    byte_span: ByteSpan,
    savings_scope: SavingsScope,
}

// Most lines occur once. Keep the first location inline, allocating a list only
// for actual repeats. Sorted keys preserve the existing fingerprint ordinals.
struct Occurrences<'a> {
    first: (&'a str, usize),
    duplicates: Vec<LineOccurrence<'a>>,
}

/// R02: Normalized exact duplicate lines (`trim + collapse-ws + ASCII-lowercase`, >= 25 B),
/// skipping code fences, 4-space indented code, inline-code-only lines, and Markdown table separators.
/// Never echoes raw line text into messages.
pub(crate) fn run_r02(ir: &ContextIr, cache: &mut RuleParseCache<'_>, findings: &mut Vec<Finding>) {
    let mut seen = BTreeMap::new();

    let is_claude = ir.runtime == Runtime::Claude;
    for rule in &ir.rules {
        let fm_end = match &rule.frontmatter {
            FrontmatterState::Parsed(d) => d.end_line,
            _ => 0,
        };
        let scope = if rule.is_always_on {
            SavingsScope::Prefix
        } else {
            SavingsScope::OnDemand
        };
        collect_file_lines(&rule.file, fm_end, scope, is_claude, cache, &mut seen);
    }

    for skill in &ir.skills {
        let fm_end = match &skill.frontmatter {
            FrontmatterState::Parsed(d) => d.end_line,
            _ => 0,
        };
        collect_file_lines(
            &skill.file,
            fm_end,
            SavingsScope::OnDemand,
            false,
            cache,
            &mut seen,
        );
    }

    let mut ord_by_key: BTreeMap<(Layer, &str, String), usize> = BTreeMap::new();

    for (norm_line, occs) in seen {
        let line_hash = crate::rules::hash_anchor(&norm_line);
        let anchor = format!("dup_line:{line_hash}");
        let (first_file, first_line) = occs.first;
        for dup in occs.duplicates {
            let next = ord_by_key
                .entry((dup.layer, dup.file, line_hash.clone()))
                .or_default();
            let ord = *next;
            *next += 1;

            let related = vec![RelatedLocation {
                file: first_file.to_owned(),
                range: Some(Range {
                    start_line: first_line,
                    end_line: first_line,
                    start_col: 1,
                    end_col: 2,
                }),
                message: format!("First occurrence at {first_file}:{first_line}"),
            }];

            findings.push(Finding {
                rule_id: "R02".to_string(),
                fingerprint: make_fingerprint("R02", dup.layer, Some(dup.file), &anchor, ord),
                severity: Severity::Warn,
                category: Category::Duplication,
                layer: dup.layer,
                file: Some(dup.file.to_owned()),
                range: Some(Range {
                    start_line: dup.line_no,
                    end_line: dup.line_no,
                    start_col: 1,
                    end_col: dup.char_len + 1,
                }),
                related_locations: related,
                matched_bytes: dup.raw_len,
                est_save_bytes: dup.raw_len,
                savings_scope: dup.savings_scope,
                message: format!(
                    "Duplicate normalized instruction line ({} B, matches {first_file}:{first_line}).",
                    dup.raw_len
                ),
                suggestion: "Keep the rule in one canonical location and delete the repeated line."
                    .to_string(),
                suppressed: false,
                byte_span: Some(dup.byte_span),
            });
        }
    }
}

fn collect_file_lines<'a>(
    file: &'a LoadedFile,
    fm_end: usize,
    savings_scope: SavingsScope,
    claude_modeled: bool,
    cache: &mut RuleParseCache<'_>,
    seen: &mut BTreeMap<String, Occurrences<'a>>,
) {
    let md = cache.markdown(file);
    let is_claude_memory = claude_modeled
        && file
            .abs_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("MEMORY.md"));

    let mut norm = String::new();
    for (idx, line) in file.content.split('\n').enumerate() {
        let line_no = idx + 1;
        if fm_end > 0 && line_no <= fm_end {
            continue;
        }
        if md.is_in_any_fence_line(line_no) || md.indented_code_lines.contains(&line_no) {
            continue;
        }
        let Some(&span) = md.line_byte_ranges.get(idx) else {
            continue;
        };
        // Claude MEMORY.md only injects the first 200 lines / 25,600 bytes into startup prefix.
        if is_claude_memory && (line_no > 200 || span.start >= 25_600) {
            break;
        }
        // Claude strips block HTML comments before prompt injection, so remove comment spans
        // from mixed lines while preserving original line numbers and source spans.
        let effective: Cow<'_, str> = if claude_modeled {
            strip_line_html_comments(line, span, &md.html_comments)
        } else {
            Cow::Borrowed(line)
        };
        let trimmed = effective.trim();
        if trimmed.len() < MIN_DUP_LINE_BYTES
            || (!claude_modeled && trimmed.starts_with("<!--"))
            || is_markdown_table_separator(trimmed)
        {
            continue;
        }
        // Skip lines that are wholly inline code (binary search on sorted spans)
        let pos = md
            .inline_code_spans
            .partition_point(|sp| sp.start <= span.start);
        if pos > 0 && md.inline_code_spans[pos - 1].end >= span.end {
            continue;
        }

        normalize_dup_line(trimmed, &mut norm);
        if norm.len() < MIN_DUP_LINE_BYTES {
            continue;
        }

        let Some(occurrences) = seen.get_mut(norm.as_str()) else {
            seen.insert(
                std::mem::take(&mut norm),
                Occurrences {
                    first: (&file.rel_path, line_no),
                    duplicates: Vec::new(),
                },
            );
            continue;
        };
        occurrences.duplicates.push(LineOccurrence {
            file: &file.rel_path,
            layer: file.layer,
            line_no,
            raw_len: effective.len() as u64,
            char_len: line.chars().count(),
            byte_span: span,
            savings_scope,
        });
    }
}

fn strip_line_html_comments<'a>(
    line: &'a str,
    line_span: ByteSpan,
    comments: &[ByteSpan],
) -> Cow<'a, str> {
    if comments.is_empty() {
        return Cow::Borrowed(line);
    }
    let start_idx = comments.partition_point(|c| c.end <= line_span.start);
    if start_idx >= comments.len() || comments[start_idx].start >= line_span.end {
        return Cow::Borrowed(line);
    }
    let mut out = String::with_capacity(line.len());
    let mut cursor = line_span.start;
    for c in &comments[start_idx..] {
        if c.start >= line_span.end {
            break;
        }
        let ov_start = c.start.max(line_span.start);
        let ov_end = c.end.min(line_span.end);
        if ov_start > cursor {
            let rel_s = cursor - line_span.start;
            let rel_e = ov_start - line_span.start;
            if let Some(seg) = line.get(rel_s..rel_e) {
                out.push_str(seg);
            }
        }
        if ov_end > cursor {
            cursor = ov_end;
        }
    }
    if cursor < line_span.end {
        let rel_s = cursor - line_span.start;
        if let Some(seg) = line.get(rel_s..) {
            out.push_str(seg);
        }
    }
    Cow::Owned(out)
}

fn normalize_dup_line(line: &str, out: &mut String) {
    out.clear();
    out.reserve(line.len());
    for word in line.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out.make_ascii_lowercase();
}

fn is_markdown_table_separator(trimmed: &str) -> bool {
    if !trimmed.contains('|') || !trimmed.contains('-') {
        return false;
    }
    trimmed
        .chars()
        .all(|c| matches!(c, '|' | '-' | ':' | ' ' | '\t'))
}
