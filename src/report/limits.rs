use std::collections::BTreeMap;
use std::fmt::Write;

use crate::model::{Completeness, Finding, ReportTruncation, ScanReport};

pub(crate) const MAX_OUTPUT_BYTES: usize = 2_000_000;
const MAX_DETAILS: usize = 500;
// Reserve space for markup, escaping, SARIF descriptors and location records.
const TEXT_BUDGET: usize = 240_000;

fn finding_cost(f: &Finding) -> usize {
    let related: usize = f
        .related_locations
        .iter()
        .map(|r| 128 + r.file.len() + r.message.len())
        .sum();
    f.file.as_deref().map_or(0, str::len) + f.message.len() + f.suggestion.len() + related
}

/// Keep whole records in original order, prioritizing blocking diagnostics.
fn select<T, K: Ord>(
    items: &mut Vec<T>,
    priority: impl Fn(&T) -> K,
    cost: impl Fn(&T) -> usize,
    mut available: usize,
    mut omitted: impl FnMut(&T),
) -> usize {
    let count = items.len();
    if count <= MAX_DETAILS && items.iter().map(&cost).sum::<usize>() <= available {
        return 0;
    }
    let mut order: Vec<_> = (0..count).collect();
    order.sort_by_key(|&index| priority(&items[index]));
    let mut keep = vec![false; count];
    let mut remaining = MAX_DETAILS;
    for index in order {
        let item = &items[index];
        let size = cost(item);
        if remaining > 0 && size <= available {
            keep[index] = true;
            available -= size;
            remaining -= 1;
        } else {
            omitted(item);
        }
    }
    let mut selected = keep.into_iter();
    items.retain(|_| selected.next().expect("one selection per record"));
    count - items.len()
}

pub(crate) fn bound_details(report: &mut ScanReport) {
    let mut omitted_by_rule = BTreeMap::new();
    let omitted_findings = select(
        &mut report.findings,
        |f| (f.suppressed, f.severity),
        finding_cost,
        TEXT_BUDGET,
        |f| {
            if let Some(count) = omitted_by_rule.get_mut(&f.rule_id) {
                *count += 1;
            } else {
                omitted_by_rule.insert(f.rule_id.clone(), 1);
            }
        },
    );
    let omitted_skips = select(
        &mut report.skips,
        |s| !s.security_relevant,
        |s| s.file.as_deref().map_or(0, str::len) + s.reason.len(),
        TEXT_BUDGET / 4,
        |_| {},
    );
    let omitted_sources = select(
        &mut report.unmeasured_sources,
        |_| (),
        String::len,
        TEXT_BUDGET / 8,
        |_| {},
    );
    if omitted_findings + omitted_skips + omitted_sources != 0 {
        report.completeness = Completeness::Incomplete;
        report.truncation = Some(ReportTruncation {
            omitted_findings,
            omitted_skips,
            omitted_sources,
            omitted_by_rule,
        });
    }
}

pub(super) fn write_notice(out: &mut String, report: &ScanReport) {
    if let Some(t) = &report.truncation {
        let _ = write!(out,"reportTruncated: omitted {} findings, {} skips, {} unmeasured sources. Counts above show displayed details; policy uses all records.",t.omitted_findings,t.omitted_skips,t.omitted_sources);
        for (rule, count) in &t.omitted_by_rule {
            let _ = write!(out, " {rule}: {count}.");
        }
        out.push('\n');
    }
}

pub(super) fn write_metadata(out: &mut String, report: &ScanReport, indent: usize) {
    if let Some(t) = &report.truncation {
        let _ = write!(out,"{:indent$}\"reportTruncated\": {{\"omittedFindings\": {}, \"omittedSkips\": {}, \"omittedSources\": {}, \"omittedByRule\": {{", "", t.omitted_findings,t.omitted_skips,t.omitted_sources);
        for (i, (rule, count)) in t.omitted_by_rule.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            crate::parse::json::escape_json_str(rule, out);
            let _ = write!(out, ": {count}");
        }
        out.push_str("}},\n");
    }
}
