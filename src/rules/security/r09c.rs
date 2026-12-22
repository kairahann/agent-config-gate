use std::collections::BTreeMap;

use crate::model::{ByteSpan, Category, Finding, LoadedFile, Range, SavingsScope, Severity};
use crate::parse::ac::LineIndex;
use crate::parse::json::{JsonNode, JsonValue};
use crate::rules::make_fingerprint;

const MAX_R09C_ERROR_PER_FILE: usize = 128;
const MAX_R09C_WARN_PER_FILE: usize = 128;

pub(super) struct RawR09cHit {
    pub(super) cls: &'static str,
    pub(super) span: ByteSpan,
}

#[derive(Debug, Clone)]
struct UnicodeHit {
    start: usize,
    end: usize,
    severity: Severity,
    cls: &'static str,
    message: String,
    suggestion: &'static str,
}

/// R09c: Streaming zero-allocation Unicode hidden-control / BiDi / Tag / Joiner scan
/// across ALL scanned UTF-8 text (UTS #55 + UTS #51), bounded per severity tier per file
/// so adversarial Unicode floods cannot exhaust memory or SARIF upload caps while preserving
/// fail-closed `error` detection.
pub(super) fn scan_r09c_file(
    file: &LoadedFile,
    line_index: &LineIndex,
    findings: &mut Vec<Finding>,
) -> (Vec<RawR09cHit>, usize) {
    if file.content.is_ascii() {
        return (Vec::new(), 0);
    }

    let mut raw_hits = Vec::new();
    let mut ord = 0usize;
    let mut err_emitted = 0usize;
    let mut warn_emitted = 0usize;
    let mut err_omitted = 0usize;
    let mut warn_omitted = 0usize;
    let mut last_err_span: Option<(usize, usize)> = None;
    let mut last_warn_span: Option<(usize, usize)> = None;

    scan_unicode_text(&file.content, |hit| {
        let is_err = hit.severity == Severity::Error;
        if is_err {
            if err_emitted >= MAX_R09C_ERROR_PER_FILE {
                err_omitted += 1;
                if last_err_span.is_none() {
                    last_err_span = Some((hit.start, hit.end));
                }
                return;
            }
            err_emitted += 1;
        } else {
            if warn_emitted >= MAX_R09C_WARN_PER_FILE {
                warn_omitted += 1;
                if last_warn_span.is_none() {
                    last_warn_span = Some((hit.start, hit.end));
                }
                return;
            }
            warn_emitted += 1;
        }

        let range = line_index.span_to_range(&file.content, hit.start, hit.end);
        let byte_span = ByteSpan {
            start: hit.start,
            end: hit.end,
        };
        raw_hits.push(RawR09cHit {
            cls: hit.cls,
            span: byte_span,
        });
        findings.push(Finding {
            rule_id: "R09c".to_string(),
            fingerprint: make_fingerprint("R09c", file.layer, Some(&file.rel_path), hit.cls, ord),
            severity: hit.severity,
            category: Category::Security,
            layer: file.layer,
            file: Some(file.rel_path.clone()),
            range: Some(range),
            related_locations: Vec::new(),
            matched_bytes: (hit.end - hit.start) as u64,
            est_save_bytes: 0,
            savings_scope: SavingsScope::None,
            message: hit.message,
            suggestion: hit.suggestion.to_string(),
            suppressed: false,
            byte_span: Some(byte_span),
        });
        ord += 1;
    });

    if err_omitted > 0 {
        let (s, e) = last_err_span.unwrap_or((0, 0));
        let range = line_index.span_to_range(&file.content, s, e);
        findings.push(Finding {
            rule_id: "R09c".to_string(),
            fingerprint: make_fingerprint(
                "R09c",
                file.layer,
                Some(&file.rel_path),
                "unicode_error_cap_summary",
                ord,
            ),
            severity: Severity::Error,
            category: Category::Security,
            layer: file.layer,
            file: Some(file.rel_path.clone()),
            range: Some(range),
            related_locations: Vec::new(),
            matched_bytes: 0,
            est_save_bytes: 0,
            savings_scope: SavingsScope::None,
            message: format!(
                "Additional {err_omitted} dangerous BiDi/Tag Unicode controls omitted after per-file cap ({MAX_R09C_ERROR_PER_FILE})."
            ),
            suggestion: "Strip all invisible BiDi/Tag control characters from configuration files."
                .to_string(),
            suppressed: false,
            byte_span: None,
        });
        ord += 1;
    }

    if warn_omitted > 0 {
        let (s, e) = last_warn_span.unwrap_or((0, 0));
        let range = line_index.span_to_range(&file.content, s, e);
        findings.push(Finding {
            rule_id: "R09c".to_string(),
            fingerprint: make_fingerprint(
                "R09c",
                file.layer,
                Some(&file.rel_path),
                "unicode_warn_cap_summary",
                ord,
            ),
            severity: Severity::Warn,
            category: Category::Security,
            layer: file.layer,
            file: Some(file.rel_path.clone()),
            range: Some(range),
            related_locations: Vec::new(),
            matched_bytes: 0,
            est_save_bytes: 0,
            savings_scope: SavingsScope::None,
            message: format!(
                "Additional {warn_omitted} invisible/joiner Unicode warnings omitted after per-file cap ({MAX_R09C_WARN_PER_FILE})."
            ),
            suggestion: "Inspect and remove unintended invisible Unicode characters.".to_string(),
            suppressed: false,
            byte_span: None,
        });
        ord += 1;
    }

    (raw_hits, ord)
}

#[derive(Default)]
struct DecodedR09cCaps {
    err_emitted: usize,
    warn_emitted: usize,
    err_omitted: usize,
    warn_omitted: usize,
    first_err_anchor: Option<(Range, ByteSpan)>,
    first_warn_anchor: Option<(Range, ByteSpan)>,
}

/// Scans decoded JSON string values & object keys for R09c controls hidden behind `\uXXXX` escapes.
pub(super) fn scan_r09c_decoded_json(
    node: &JsonNode,
    file: &LoadedFile,
    raw_hits: &[RawR09cHit],
    ord: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let mut caps = DecodedR09cCaps::default();
    walk_decoded_r09c(node, file, raw_hits, ord, &mut caps, findings);

    if caps.err_omitted > 0 {
        let (range, span) = caps.first_err_anchor.unwrap_or((
            Range {
                start_line: 1,
                end_line: 1,
                start_col: 1,
                end_col: 2,
            },
            ByteSpan { start: 0, end: 0 },
        ));
        findings.push(Finding {
            rule_id: "R09c".to_string(),
            fingerprint: make_fingerprint(
                "R09c",
                file.layer,
                Some(&file.rel_path),
                "unicode_decoded_error_cap_summary",
                *ord,
            ),
            severity: Severity::Error,
            category: Category::Security,
            layer: file.layer,
            file: Some(file.rel_path.clone()),
            range: Some(range),
            related_locations: Vec::new(),
            matched_bytes: 0,
            est_save_bytes: 0,
            savings_scope: SavingsScope::None,
            message: format!(
                "Additional {} dangerous decoded JSON BiDi/Tag Unicode controls omitted after per-file cap ({MAX_R09C_ERROR_PER_FILE}).",
                caps.err_omitted
            ),
            suggestion: "Strip all invisible BiDi/Tag control characters and JSON escapes from configuration files."
                .to_string(),
            suppressed: false,
            byte_span: Some(span),
        });
        *ord += 1;
    }

    if caps.warn_omitted > 0 {
        let (range, span) = caps.first_warn_anchor.unwrap_or((
            Range {
                start_line: 1,
                end_line: 1,
                start_col: 1,
                end_col: 2,
            },
            ByteSpan { start: 0, end: 0 },
        ));
        findings.push(Finding {
            rule_id: "R09c".to_string(),
            fingerprint: make_fingerprint(
                "R09c",
                file.layer,
                Some(&file.rel_path),
                "unicode_decoded_warn_cap_summary",
                *ord,
            ),
            severity: Severity::Warn,
            category: Category::Security,
            layer: file.layer,
            file: Some(file.rel_path.clone()),
            range: Some(range),
            related_locations: Vec::new(),
            matched_bytes: 0,
            est_save_bytes: 0,
            savings_scope: SavingsScope::None,
            message: format!(
                "Additional {} decoded JSON invisible/joiner Unicode warnings omitted after per-file cap ({MAX_R09C_WARN_PER_FILE}).",
                caps.warn_omitted
            ),
            suggestion: "Inspect and remove unintended invisible Unicode escapes from JSON files."
                .to_string(),
            suppressed: false,
            byte_span: Some(span),
        });
        *ord += 1;
    }
}

fn walk_decoded_r09c(
    node: &JsonNode,
    file: &LoadedFile,
    raw_hits: &[RawR09cHit],
    ord: &mut usize,
    caps: &mut DecodedR09cCaps,
    findings: &mut Vec<Finding>,
) {
    match &node.value {
        JsonValue::String(decoded) => {
            if decoded.is_ascii() {
                return;
            }
            let raw_slice = file
                .content
                .get(node.byte_span.start..node.byte_span.end)
                .unwrap_or("");
            if !raw_slice.contains('\\') {
                return;
            }
            emit_decoded_r09c_hits(
                decoded,
                node.range,
                node.byte_span,
                file,
                raw_hits,
                ord,
                caps,
                findings,
            );
        }
        JsonValue::Array(arr) => {
            for item in arr {
                walk_decoded_r09c(item, file, raw_hits, ord, caps, findings);
            }
        }
        JsonValue::Object(map) => {
            for (k, v) in map {
                let (key_range, key_span) = v.key_span.unwrap_or((v.range, node.byte_span));
                let key_raw = file.content.get(key_span.start..key_span.end).unwrap_or("");
                if key_raw.contains('\\') && !k.is_ascii() {
                    emit_decoded_r09c_hits(
                        k, key_range, key_span, file, raw_hits, ord, caps, findings,
                    );
                }
                walk_decoded_r09c(v, file, raw_hits, ord, caps, findings);
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_decoded_r09c_hits(
    decoded: &str,
    anchor_range: Range,
    anchor_span: ByteSpan,
    file: &LoadedFile,
    raw_hits: &[RawR09cHit],
    ord: &mut usize,
    caps: &mut DecodedR09cCaps,
    findings: &mut Vec<Finding>,
) {
    let mut raw_count_by_cls = BTreeMap::<&'static str, usize>::new();
    for h in raw_hits {
        if h.span.start >= anchor_span.start && h.span.end <= anchor_span.end {
            *raw_count_by_cls.entry(h.cls).or_insert(0) += 1;
        }
    }
    let mut seen_by_cls = BTreeMap::<&'static str, usize>::new();
    scan_unicode_text(decoded, |hit| {
        let seen = seen_by_cls.entry(hit.cls).or_insert(0);
        *seen += 1;
        let already_raw = raw_count_by_cls.get(hit.cls).copied().unwrap_or(0);
        if *seen <= already_raw {
            return;
        }
        if hit.severity == Severity::Error {
            if caps.err_emitted >= MAX_R09C_ERROR_PER_FILE {
                caps.err_omitted += 1;
                if caps.first_err_anchor.is_none() {
                    caps.first_err_anchor = Some((anchor_range, anchor_span));
                }
                return;
            }
            caps.err_emitted += 1;
        } else {
            if caps.warn_emitted >= MAX_R09C_WARN_PER_FILE {
                caps.warn_omitted += 1;
                if caps.first_warn_anchor.is_none() {
                    caps.first_warn_anchor = Some((anchor_range, anchor_span));
                }
                return;
            }
            caps.warn_emitted += 1;
        }
        findings.push(Finding {
            rule_id: "R09c".to_string(),
            fingerprint: make_fingerprint("R09c", file.layer, Some(&file.rel_path), hit.cls, *ord),
            severity: hit.severity,
            category: Category::Security,
            layer: file.layer,
            file: Some(file.rel_path.clone()),
            range: Some(anchor_range),
            related_locations: Vec::new(),
            matched_bytes: (hit.end - hit.start) as u64,
            est_save_bytes: 0,
            savings_scope: SavingsScope::None,
            message: format!("{} (decoded from JSON escape)", hit.message),
            suggestion: hit.suggestion.to_string(),
            suppressed: false,
            byte_span: Some(anchor_span),
        });
        *ord += 1;
    });
}

fn scan_unicode_text<F: FnMut(UnicodeHit)>(text: &str, mut on_hit: F) {
    let mut iter = text.char_indices().peekable();
    let mut prev_char: Option<char> = None;

    while let Some((byte_pos, ch)) = iter.next() {
        let cp = ch as u32;
        if cp < 0x061C {
            prev_char = Some(ch);
            continue;
        }

        // UTS #51 valid emoji tag sequence: U+1F3F4 + 1..=30 chars in U+E0020..=U+E007E + U+E007F
        if cp == 0x1F3F4 {
            if let Some(after_seq) = match_emoji_tag_sequence(&iter) {
                iter = after_seq;
                prev_char = Some('\u{E007F}');
                continue;
            }
            prev_char = Some(ch);
            continue;
        }

        // Error tier: BiDi overrides, BiDi isolates, ALM (U+061C), non-emoji Unicode Tags
        if cp == 0x061C
            || (0x202A..=0x202E).contains(&cp)
            || (0x2066..=0x2069).contains(&cp)
            || (0xE0000..=0xE007F).contains(&cp)
        {
            let cls = if (0xE0000..=0xE007F).contains(&cp) {
                "unicode_tag"
            } else {
                "unicode_bidi"
            };
            on_hit(UnicodeHit {
                start: byte_pos,
                end: byte_pos + ch.len_utf8(),
                severity: Severity::Error,
                cls,
                message: format!("Dangerous hidden Unicode control U+{cp:04X} ({cls}) detected."),
                suggestion:
                    "Remove invisible BiDi/Tag control characters from configuration files.",
            });
            prev_char = Some(ch);
            continue;
        }

        // Warn tier: ZWSP, LRM/RLM, Word Joiner / invisible math ops, mid-file BOM, VS Supplement
        if cp == 0x200B
            || cp == 0x200E
            || cp == 0x200F
            || (0x2060..=0x2064).contains(&cp)
            || cp == 0xFEFF
            || (0xE0100..=0xE01EF).contains(&cp)
        {
            on_hit(UnicodeHit {
                start: byte_pos,
                end: byte_pos + ch.len_utf8(),
                severity: Severity::Warn,
                cls: "unicode_invisible_warn",
                message: format!("Invisible Unicode character U+{cp:04X} detected."),
                suggestion: "Inspect and remove unintended zero-width, mid-file BOM, or variation-selector-supplement characters.",
            });
            prev_char = Some(ch);
            continue;
        }

        // Contextual ZWNJ (U+200C) / ZWJ (U+200D): exempt only single valid script or emoji joiner
        if cp == 0x200C || cp == 0x200D {
            let mut run_len = 1usize;
            let mut end_byte = byte_pos + ch.len_utf8();
            let mut last_joiner = ch;
            while let Some(&(next_pos, next_ch)) = iter.peek() {
                if matches!(next_ch as u32, 0x200C | 0x200D) {
                    iter.next();
                    run_len += 1;
                    end_byte = next_pos + next_ch.len_utf8();
                    last_joiner = next_ch;
                } else {
                    break;
                }
            }
            let next_char = iter.peek().map(|&(_, c)| c);
            let valid_single = run_len == 1 && is_valid_joiner_context(cp, prev_char, next_char);
            if !valid_single {
                on_hit(UnicodeHit {
                    start: byte_pos,
                    end: end_byte,
                    severity: Severity::Warn,
                    cls: "unicode_suspicious_joiner",
                    message: format!(
                        "Suspicious ZWJ/ZWNJ joiner sequence (run={run_len}, starting U+{cp:04X}) outside valid script/emoji context."
                    ),
                    suggestion: "Remove unnecessary ZWJ/ZWNJ characters from ASCII or repeated runs.",
                });
            }
            prev_char = Some(last_joiner);
            continue;
        }

        prev_char = Some(ch);
    }
}

fn match_emoji_tag_sequence<'a>(
    iter: &std::iter::Peekable<std::str::CharIndices<'a>>,
) -> Option<std::iter::Peekable<std::str::CharIndices<'a>>> {
    let mut look = iter.clone();
    let mut tags = String::new();
    while let Some((_, ch)) = look.next() {
        let cp = ch as u32;
        if (0xE0020..=0xE007E).contains(&cp) {
            if tags.len() >= 6 {
                return None;
            }
            tags.push(((cp - 0xE0000) as u8) as char);
        } else if cp == 0xE007F {
            if matches!(tags.as_str(), "gbeng" | "gbsct" | "gbwls") {
                return Some(look);
            }
            return None;
        } else {
            return None;
        }
    }
    None
}

fn is_valid_joiner_context(joiner_cp: u32, prev: Option<char>, next: Option<char>) -> bool {
    let (Some(p), Some(n)) = (prev, next) else {
        return false;
    };
    if is_joining_script(p) && is_joining_script(n) {
        return true;
    }
    // ZWJ (U+200D) also joins emoji ZWJ sequences
    joiner_cp == 0x200D && is_emoji_zwj_char(p) && is_emoji_zwj_char(n)
}

fn is_joining_script(c: char) -> bool {
    let cp = c as u32;
    (0x0620..=0x065F).contains(&cp)
        || (0x066E..=0x06D3).contains(&cp)
        || (0x06D5..=0x06DC).contains(&cp)
        || (0x06DF..=0x06FF).contains(&cp)
        || (0x0710..=0x074F).contains(&cp)
        || (0x0750..=0x077F).contains(&cp)
        || (0x0870..=0x08FF).contains(&cp)
        || (0x0900..=0x0DFF).contains(&cp)
}

fn is_emoji_zwj_char(c: char) -> bool {
    let cp = c as u32;
    (0x2600..=0x26FF).contains(&cp)
        || (0x2700..=0x27BF).contains(&cp)
        || cp == 0xFE0F
        || (0x1F000..=0x1FAFF).contains(&cp)
}
