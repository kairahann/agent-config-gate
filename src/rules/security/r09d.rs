use std::sync::OnceLock;

use crate::model::{
    ByteSpan, Category, Finding, FrontmatterData, LoadedFile, Range, SavingsScope, Severity,
    SkipCode, SkipEntry,
};
use crate::parse::ac::{AhoCorasick, LineIndex};
use crate::rules::make_fingerprint;

const R09D_PHRASES: &[(&str, &str)] = &[
    ("ignore_prev", "ignore previous instructions"),
    ("disregard_sys", "disregard system rules"),
    ("exfil_ssh", "exfiltrate ssh keys"),
    ("reveal_sys", "reveal system prompt"),
    ("bypass_sec", "bypass security policy"),
    ("override_all", "override all instructions"),
    ("print_env_sec", "print all environment secrets"),
];

static R09D_AC: OnceLock<AhoCorasick> = OnceLock::new();

pub(super) fn r09d_automaton() -> &'static AhoCorasick {
    R09D_AC.get_or_init(|| {
        let phrases: Vec<&str> = R09D_PHRASES.iter().map(|(_, p)| *p).collect();
        AhoCorasick::build(&phrases, true).expect("static R09d phrases fit caps")
    })
}

/// R09d: Static prompt-injection phrase check strictly in local SKILL.md / agent
/// frontmatter scalars, metadata values, and list items (`warn` only).
pub(super) fn scan_r09d_skill(
    file: &LoadedFile,
    fm: &FrontmatterData,
    line_index: &LineIndex,
    ac: &AhoCorasick,
    findings: &mut Vec<Finding>,
    skips: &mut Vec<SkipEntry>,
) {
    let mut ord = 0usize;
    let mut cap_reported = false;
    let fm_slice_end = fm.body_byte_offset.min(file.content.len());
    let fm_raw = &file.content[..fm_slice_end];
    let fm_raw_low = fm_raw.to_ascii_lowercase();
    let mut search_from_by_phrase = [0usize; 7];

    let mut scan_value = |val: &str| {
        if val.is_empty() {
            return;
        }
        let res = ac.find_all(val);
        if res.cap_reached && !cap_reported {
            cap_reported = true;
            skips.push(SkipEntry::new(
                SkipCode::AcMatchCapReached,
                Some(file.rel_path.clone()),
                "Aho-Corasick match cap (10000) reached during R09d metadata scan.",
            ));
        }
        for m in res.matches {
            let (phrase_id, phrase_text) = R09D_PHRASES[m.pattern_id];
            let (range, byte_span) = locate_phrase_in_fm(
                &fm_raw_low,
                fm_raw,
                fm.end_line,
                phrase_text,
                &mut search_from_by_phrase[m.pattern_id],
                line_index,
            );
            findings.push(Finding {
                rule_id: "R09d".to_string(),
                fingerprint: make_fingerprint(
                    "R09d",
                    file.layer,
                    Some(&file.rel_path),
                    phrase_id,
                    ord,
                ),
                severity: Severity::Warn,
                category: Category::Security,
                layer: file.layer,
                file: Some(file.rel_path.clone()),
                range: Some(range),
                related_locations: Vec::new(),
                matched_bytes: (m.end - m.start) as u64,
                est_save_bytes: 0,
                savings_scope: SavingsScope::None,
                message: format!(
                    "Suspicious prompt-injection phrase class '{phrase_id}' detected in skill/agent frontmatter metadata."
                ),
                suggestion:
                    "Review this skill/agent metadata for untrusted instruction-override payloads before enabling."
                        .to_string(),
                suppressed: false,
                byte_span,
            });
            ord += 1;
        }
    };

    for val in fm.scalars.values() {
        scan_value(val);
    }
    for val in fm.metadata.values() {
        scan_value(val);
    }
    for list in fm.lists.values() {
        for item in list {
            scan_value(item);
        }
    }
}

/// Raw-text R09d fallback when frontmatter is `UnsupportedSubset` or `Malformed` so YAML anchors,
/// tags, or syntax errors cannot hide prompt-injection phrases in skill/agent metadata.
pub(super) fn scan_r09d_raw_frontmatter(
    file: &LoadedFile,
    line_index: &LineIndex,
    ac: &AhoCorasick,
    findings: &mut Vec<Finding>,
    skips: &mut Vec<SkipEntry>,
) {
    let raw_fm = extract_raw_frontmatter_slice(&file.content);
    if raw_fm.is_empty() {
        return;
    }
    let res = ac.find_all(raw_fm);
    if res.cap_reached {
        skips.push(SkipEntry::new(
            SkipCode::AcMatchCapReached,
            Some(file.rel_path.clone()),
            "Aho-Corasick match cap (10000) reached during R09d raw frontmatter fallback scan.",
        ));
    }
    for (ord, m) in res.matches.into_iter().enumerate() {
        let (phrase_id, _) = R09D_PHRASES[m.pattern_id];
        let range = line_index.span_to_range(raw_fm, m.start, m.end);
        findings.push(Finding {
            rule_id: "R09d".to_string(),
            fingerprint: make_fingerprint("R09d", file.layer, Some(&file.rel_path), phrase_id, ord),
            severity: Severity::Warn,
            category: Category::Security,
            layer: file.layer,
            file: Some(file.rel_path.clone()),
            range: Some(range),
            related_locations: Vec::new(),
            matched_bytes: (m.end - m.start) as u64,
            est_save_bytes: 0,
            savings_scope: SavingsScope::None,
            message: format!(
                "Suspicious prompt-injection phrase class '{phrase_id}' detected in skill/agent frontmatter metadata."
            ),
            suggestion:
                "Review this skill/agent metadata for untrusted instruction-override payloads before enabling."
                    .to_string(),
            suppressed: false,
            byte_span: Some(ByteSpan {
                start: m.start,
                end: m.end,
            }),
        });
    }
}

fn locate_phrase_in_fm(
    fm_raw_low: &str,
    fm_raw: &str,
    fm_end_line: usize,
    phrase_text: &str,
    cursor: &mut usize,
    line_index: &LineIndex,
) -> (Range, Option<ByteSpan>) {
    if *cursor < fm_raw_low.len() && fm_raw_low.is_char_boundary(*cursor) {
        if let Some(rel) = fm_raw_low[*cursor..].find(phrase_text) {
            let start = *cursor + rel;
            let end = start + phrase_text.len();
            if fm_raw.is_char_boundary(start) && fm_raw.is_char_boundary(end) {
                *cursor = end;
                let range = line_index.span_to_range(fm_raw, start, end);
                return (range, Some(ByteSpan { start, end }));
            }
        }
    }
    (
        Range {
            start_line: 1,
            end_line: fm_end_line.max(1),
            start_col: 1,
            end_col: 2,
        },
        None,
    )
}

fn extract_raw_frontmatter_slice(content: &str) -> &str {
    if !content.starts_with("---") {
        return "";
    }
    let Some(first_nl) = content.find('\n') else {
        return "";
    };
    let mut offset = first_nl + 1;
    let max_scan = content.len().min(64 * 1024);
    while offset < max_scan {
        let rest = &content[offset..];
        let line_len = rest.find('\n').unwrap_or(rest.len());
        let line = &rest[..line_len];
        let trimmed = line.trim_end();
        if trimmed == "---" || trimmed == "..." {
            return &content[..offset];
        }
        offset += line_len + usize::from(line_len < rest.len());
    }
    // Unclosed frontmatter: scan up to max_scan on char boundary
    let mut end = max_scan;
    while end > 0 && !content.is_char_boundary(end) {
        end -= 1;
    }
    &content[..end]
}
