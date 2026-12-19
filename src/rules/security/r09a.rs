use std::collections::BTreeMap;

use crate::model::{
    ByteSpan, Category, Finding, LoadedFile, Range, SavingsScope, Severity, SkipCode, SkipEntry,
};
use crate::parse::ac::{AhoCorasick, LineIndex};
use crate::parse::json::{JsonNode, JsonValue};
use crate::parse::markdown::MarkdownScan;
use crate::rules::{make_fingerprint, RuleRunOptions};

use super::providers::{validate_provider_token, PROVIDERS};

pub(super) struct RawR09aHit {
    pub(super) kind: &'static str,
    pub(super) span: ByteSpan,
}

pub(super) fn scan_r09a_file(
    file: &LoadedFile,
    ac: &AhoCorasick,
    line_index: &LineIndex,
    md_scan: Option<&MarkdownScan>,
    opts: &RuleRunOptions,
    findings: &mut Vec<Finding>,
    skips: &mut Vec<SkipEntry>,
) -> (Vec<RawR09aHit>, BTreeMap<&'static str, usize>) {
    let res = ac.find_all(&file.content);
    if res.cap_reached {
        skips.push(SkipEntry::new(
            SkipCode::AcMatchCapReached,
            Some(file.rel_path.clone()),
            "Aho-Corasick match cap (10000) reached during R09a security scan.",
        ));
    }

    let mut last_emitted_end = 0usize;
    let mut ord_by_kind = BTreeMap::<&'static str, usize>::new();
    let mut raw_hits = Vec::new();

    for m in res.matches {
        if m.start < last_emitted_end {
            continue;
        }
        let spec = &PROVIDERS[m.pattern_id];
        let Some((token_end, redacted_label)) =
            validate_provider_token(&file.content, m.start, spec)
        else {
            continue;
        };

        last_emitted_end = token_end;
        let token_len = (token_end - m.start) as u64;
        let in_closed_fence = md_scan
            .map(|md| md.is_in_closed_fence(m.start))
            .unwrap_or(false);

        let severity = if in_closed_fence && !opts.scan_examples {
            Severity::Warn
        } else {
            Severity::Error
        };

        let ord = *ord_by_kind.entry(spec.kind).or_insert(0);
        *ord_by_kind.get_mut(spec.kind).unwrap() += 1;

        let range = line_index.span_to_range(&file.content, m.start, token_end);
        let fence_note = if in_closed_fence {
            " inside fenced code block"
        } else {
            ""
        };
        let byte_span = ByteSpan {
            start: m.start,
            end: token_end,
        };
        raw_hits.push(RawR09aHit {
            kind: spec.kind,
            span: byte_span,
        });
        findings.push(Finding {
            rule_id: "R09a".to_string(),
            fingerprint: make_fingerprint(
                "R09a",
                file.layer,
                Some(&file.rel_path),
                spec.kind,
                ord,
            ),
            severity,
            category: Category::Security,
            layer: file.layer,
            file: Some(file.rel_path.clone()),
            range: Some(range),
            related_locations: Vec::new(),
            matched_bytes: token_len,
            est_save_bytes: 0,
            savings_scope: SavingsScope::None,
            message: format!(
                "Hardcoded {} detected{fence_note} ({redacted_label})",
                spec.label
            ),
            suggestion:
                "Move credential to an environment variable or secret store and rotate the exposed key."
                    .to_string(),
            suppressed: false,
            byte_span: Some(byte_span),
        });
    }

    (raw_hits, ord_by_kind)
}

/// Scans decoded JSON string values & object keys for R09a tokens hidden behind `\uXXXX` escapes.
#[allow(clippy::too_many_arguments)]
pub(super) fn scan_r09a_decoded_json(
    node: &JsonNode,
    file: &LoadedFile,
    ac: &AhoCorasick,
    raw_hits: &[RawR09aHit],
    ord_by_kind: &mut BTreeMap<&'static str, usize>,
    findings: &mut Vec<Finding>,
    skips: &mut Vec<SkipEntry>,
) {
    match &node.value {
        JsonValue::String(decoded) => {
            let raw_slice = file
                .content
                .get(node.byte_span.start..node.byte_span.end)
                .unwrap_or("");
            if !raw_slice.contains('\\') {
                return;
            }
            scan_decoded_text_for_r09a(
                decoded,
                node.range,
                node.byte_span,
                file,
                ac,
                raw_hits,
                ord_by_kind,
                findings,
                skips,
            );
        }
        JsonValue::Array(arr) => {
            for item in arr {
                scan_r09a_decoded_json(item, file, ac, raw_hits, ord_by_kind, findings, skips);
            }
        }
        JsonValue::Object(map) => {
            for (k, v) in map {
                let (key_range, key_span) = v.key_span.unwrap_or((v.range, node.byte_span));
                let key_raw = file.content.get(key_span.start..key_span.end).unwrap_or("");
                if key_raw.contains('\\') {
                    scan_decoded_text_for_r09a(
                        k,
                        key_range,
                        key_span,
                        file,
                        ac,
                        raw_hits,
                        ord_by_kind,
                        findings,
                        skips,
                    );
                }
                scan_r09a_decoded_json(v, file, ac, raw_hits, ord_by_kind, findings, skips);
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_decoded_text_for_r09a(
    decoded: &str,
    anchor_range: Range,
    anchor_span: ByteSpan,
    file: &LoadedFile,
    ac: &AhoCorasick,
    raw_hits: &[RawR09aHit],
    ord_by_kind: &mut BTreeMap<&'static str, usize>,
    findings: &mut Vec<Finding>,
    skips: &mut Vec<SkipEntry>,
) {
    let res = ac.find_all(decoded);
    if res.cap_reached {
        skips.push(SkipEntry::new(
            SkipCode::AcMatchCapReached,
            Some(file.rel_path.clone()),
            "Aho-Corasick match cap (10000) reached during decoded JSON R09a scan.",
        ));
    }
    if res.matches.is_empty() {
        return;
    }

    let mut raw_count_by_kind = BTreeMap::<&'static str, usize>::new();
    for hit in raw_hits {
        if hit.span.start >= anchor_span.start && hit.span.end <= anchor_span.end {
            *raw_count_by_kind.entry(hit.kind).or_insert(0) += 1;
        }
    }

    let mut seen_decoded_by_kind = BTreeMap::<&'static str, usize>::new();
    let mut last_end = 0usize;
    for m in res.matches {
        if m.start < last_end {
            continue;
        }
        let spec = &PROVIDERS[m.pattern_id];
        let Some((token_end, redacted_label)) = validate_provider_token(decoded, m.start, spec)
        else {
            continue;
        };
        last_end = token_end;

        let seen = seen_decoded_by_kind.entry(spec.kind).or_insert(0);
        *seen += 1;
        let already_raw = raw_count_by_kind.get(spec.kind).copied().unwrap_or(0);
        if *seen <= already_raw {
            continue;
        }

        let ord = *ord_by_kind.entry(spec.kind).or_insert(0);
        *ord_by_kind.get_mut(spec.kind).unwrap() += 1;
        let token_len = (token_end - m.start) as u64;

        findings.push(Finding {
            rule_id: "R09a".to_string(),
            fingerprint: make_fingerprint(
                "R09a",
                file.layer,
                Some(&file.rel_path),
                spec.kind,
                ord,
            ),
            severity: Severity::Error,
            category: Category::Security,
            layer: file.layer,
            file: Some(file.rel_path.clone()),
            range: Some(anchor_range),
            related_locations: Vec::new(),
            matched_bytes: token_len,
            est_save_bytes: 0,
            savings_scope: SavingsScope::None,
            message: format!(
                "Hardcoded {} detected in JSON string ({redacted_label})",
                spec.label
            ),
            suggestion:
                "Move credential to an environment variable or secret store and rotate the exposed key."
                    .to_string(),
            suppressed: false,
            byte_span: Some(anchor_span),
        });
    }
}
