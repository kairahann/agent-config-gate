mod catalog;

use catalog::{NotificationDescriptor, RuleDescriptor, NOTIFICATION_CATALOG, RULE_CATALOG};
use std::collections::BTreeMap;
use std::fmt::Write;

use super::json::write_str_field;
use crate::config::is_r09_rule;
use crate::model::{Finding, Range, RelatedLocation, ScanReport, Severity, SkipEntry};
use crate::parse::json::escape_json_str;

pub fn render_sarif(report: &ScanReport) -> String {
    let mut out = String::with_capacity(8192);
    out.push_str("{\n");
    write_str_field(
        &mut out,
        2,
        "$schema",
        "https://json.schemastore.org/sarif-2.1.0.json",
        true,
    );
    write_str_field(&mut out, 2, "version", "2.1.0", true);
    out.push_str("  \"runs\": [\n");
    write_sarif_run(&mut out, report, "acg", &report.findings, &report.skips);
    out.push('\n');
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

/// Renders multi-runtime SARIF 2.1.0 output: one run per evaluated runtime profile
/// containing non-`R09*` findings/skips, plus one dedicated `acg/security` run containing
/// deduplicated `R09*` findings and security-relevant skips across the union.
pub fn render_sarif_multi(reports: &[ScanReport]) -> String {
    if reports.is_empty() {
        return String::from(
            "{\n  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n  \"version\": \"2.1.0\",\n  \"runs\": []\n}\n",
        );
    }
    let mut out = String::with_capacity(16384);
    out.push_str("{\n");
    write_str_field(
        &mut out,
        2,
        "$schema",
        "https://json.schemastore.org/sarif-2.1.0.json",
        true,
    );
    write_str_field(&mut out, 2, "version", "2.1.0", true);
    out.push_str("  \"runs\": [\n");

    let mut seen_sec_fp = std::collections::BTreeSet::new();
    let mut sec_findings: Vec<Finding> = Vec::new();
    let mut seen_sec_skips = std::collections::BTreeSet::new();
    let mut sec_skips: Vec<SkipEntry> = Vec::new();

    let mut merged_trunc: Option<crate::model::ReportTruncation> = None;
    for report in reports {
        let non_sec_findings: Vec<Finding> = report
            .findings
            .iter()
            .filter(|f| {
                if is_r09_rule(&f.rule_id) {
                    if seen_sec_fp.insert(f.fingerprint.clone()) {
                        sec_findings.push((*f).clone());
                    }
                    false
                } else {
                    true
                }
            })
            .cloned()
            .collect();
        let non_sec_skips: Vec<SkipEntry> = report
            .skips
            .iter()
            .filter(|s| {
                if s.security_relevant {
                    let key = (s.code, s.file.clone(), s.reason.clone());
                    if seen_sec_skips.insert(key) {
                        sec_skips.push((*s).clone());
                    }
                    false
                } else {
                    true
                }
            })
            .cloned()
            .collect();
        if let Some(ref tr) = report.truncation {
            let m = merged_trunc.get_or_insert_with(|| crate::model::ReportTruncation {
                omitted_findings: 0,
                omitted_skips: 0,
                omitted_sources: 0,
                omitted_by_rule: BTreeMap::new(),
            });
            m.omitted_findings = m.omitted_findings.saturating_add(tr.omitted_findings);
            m.omitted_skips = m.omitted_skips.saturating_add(tr.omitted_skips);
            m.omitted_sources = m.omitted_sources.saturating_add(tr.omitted_sources);
            for (k, v) in &tr.omitted_by_rule {
                let entry = m.omitted_by_rule.entry(k.clone()).or_insert(0);
                *entry = entry.saturating_add(*v);
            }
        }
        write_sarif_run(&mut out, report, "acg", &non_sec_findings, &non_sec_skips);
        out.push_str(",\n");
    }

    let mut sec_meta = reports[0].clone();
    sec_meta.runtime_profile = "security-union".to_string();
    sec_meta.completeness = if !sec_skips.is_empty() || merged_trunc.is_some() {
        crate::model::Completeness::Incomplete
    } else {
        crate::model::Completeness::Complete
    };
    sec_meta.truncation = merged_trunc;
    sec_meta.unmeasured_sources = Vec::new();
    write_sarif_run(
        &mut out,
        &sec_meta,
        "acg/security",
        &sec_findings,
        &sec_skips,
    );
    out.push('\n');
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

fn write_sarif_run(
    out: &mut String,
    report: &ScanReport,
    driver_name: &str,
    findings: &[Finding],
    skips: &[SkipEntry],
) {
    // Build deterministic rule index map covering full catalog + any unexpected rule IDs.
    let mut rule_index_map: BTreeMap<&str, usize> = BTreeMap::new();
    let mut extra_rule_ids: Vec<&str> = Vec::new();

    for (idx, desc) in RULE_CATALOG.iter().enumerate() {
        rule_index_map.insert(desc.id, idx);
    }
    for f in findings {
        if !rule_index_map.contains_key(f.rule_id.as_str()) {
            let next_idx = RULE_CATALOG.len() + extra_rule_ids.len();
            rule_index_map.insert(f.rule_id.as_str(), next_idx);
            extra_rule_ids.push(f.rule_id.as_str());
        }
    }

    out.push_str("    {\n");
    write_str_field(out, 6, "columnKind", "unicodeCodePoints", true);

    // tool.driver
    out.push_str("      \"tool\": {\n");
    out.push_str("        \"driver\": {\n");
    write_str_field(out, 10, "name", driver_name, true);
    write_str_field(out, 10, "fullName", "Agent Config Gate (acg)", true);
    write_str_field(out, 10, "version", &report.tool_version, true);
    write_str_field(out, 10, "semanticVersion", &report.tool_version, true);

    // rules
    out.push_str("          \"rules\": [\n");
    let total_rules = RULE_CATALOG.len() + extra_rule_ids.len();
    for (idx, desc) in RULE_CATALOG.iter().enumerate() {
        write_rule_descriptor(out, desc);
        if idx + 1 < total_rules {
            out.push_str(",\n");
        } else {
            out.push('\n');
        }
    }
    for (extra_i, id) in extra_rule_ids.iter().enumerate() {
        let fallback = RuleDescriptor {
            id,
            name: "CustomRule",
            short_desc: "Agent Config Gate diagnostic rule.",
            default_level: "warning",
            category: "policy",
            tags: &["policy"],
            security_severity: None,
            tamper_locked: false,
            rationale: "Agent Config Gate diagnostic rule.",
            remediation: "Review the reported finding location and adjust configuration as needed.",
        };
        write_rule_descriptor(out, &fallback);
        if RULE_CATALOG.len() + extra_i + 1 < total_rules {
            out.push_str(",\n");
        } else {
            out.push('\n');
        }
    }
    out.push_str("          ],\n");

    // notifications (descriptors for all toolExecutionNotifications skip codes)
    out.push_str("          \"notifications\": [\n");
    for (idx, desc) in NOTIFICATION_CATALOG.iter().enumerate() {
        write_notification_descriptor(out, desc);
        if idx + 1 < NOTIFICATION_CATALOG.len() {
            out.push_str(",\n");
        } else {
            out.push('\n');
        }
    }
    out.push_str("          ]\n");
    out.push_str("        }\n");
    out.push_str("      },\n");

    // invocations
    let mut inv_report = report.clone();
    inv_report.skips = skips.to_vec();
    write_invocations(out, &inv_report);
    out.push_str(",\n");

    // results
    out.push_str("      \"results\": [");
    for (i, finding) in findings.iter().enumerate() {
        if i == 0 {
            out.push('\n');
        } else {
            out.push_str(",\n");
        }
        let rule_idx = rule_index_map
            .get(finding.rule_id.as_str())
            .copied()
            .unwrap_or(0);
        write_result(out, report, finding, rule_idx);
    }
    if !findings.is_empty() {
        out.push_str("\n      ");
    }
    out.push_str("]\n");

    out.push_str("    }");
}

fn write_notification_descriptor(out: &mut String, desc: &NotificationDescriptor) {
    out.push_str("            {\n");
    write_str_field(out, 14, "id", desc.id, true);
    out.push_str("              \"shortDescription\": {\n");
    write_str_field(out, 16, "text", desc.short_desc, false);
    out.push_str("              },\n");
    out.push_str("              \"defaultConfiguration\": {\n");
    write_str_field(out, 16, "level", desc.default_level, false);
    out.push_str("              },\n");
    out.push_str("              \"properties\": {\n");
    let _ = writeln!(
        out,
        "                \"securityRelevant\": {}",
        desc.security_relevant
    );
    out.push_str("              }\n");
    out.push_str("            }");
}

fn write_rule_descriptor(out: &mut String, desc: &RuleDescriptor<'_>) {
    out.push_str("            {\n");
    write_str_field(out, 14, "id", desc.id, true);
    write_str_field(out, 14, "name", desc.name, true);
    out.push_str("              \"shortDescription\": {\n");
    write_str_field(out, 16, "text", desc.short_desc, false);
    out.push_str("              },\n");
    out.push_str("              \"defaultConfiguration\": {\n");
    write_str_field(out, 16, "level", desc.default_level, false);
    out.push_str("              },\n");
    out.push_str("              \"properties\": {\n");
    write_str_field(out, 16, "category", desc.category, true);
    out.push_str("                \"tags\": [");
    for (i, tag) in desc.tags.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        escape_json_str(tag, out);
    }
    if let Some(sec_sev) = desc.security_severity {
        out.push_str("],\n");
        write_str_field(out, 16, "security-severity", sec_sev, false);
    } else {
        out.push_str("]\n");
    }
    out.push_str("              }\n");
    out.push_str("            }");
}

fn write_invocations(out: &mut String, report: &ScanReport) {
    out.push_str("      \"invocations\": [\n");
    out.push_str("        {\n");
    out.push_str("          \"executionSuccessful\": true,\n");

    // toolExecutionNotifications from skips
    out.push_str("          \"toolExecutionNotifications\": [");
    for (i, sk) in report.skips.iter().enumerate() {
        if i == 0 {
            out.push('\n');
        } else {
            out.push_str(",\n");
        }
        write_skip_notification(out, sk);
    }
    if !report.skips.is_empty() {
        out.push_str("\n          ");
    }
    out.push_str("],\n");

    // properties carrying acg run metadata
    out.push_str("          \"properties\": {\n");
    write_str_field(out, 12, "runtime", report.runtime.as_str(), true);
    write_str_field(out, 12, "runtimeProfile", &report.runtime_profile, true);
    write_str_field(out, 12, "pathBase", report.path_base.as_str(), true);
    write_str_field(out, 12, "completeness", report.completeness.as_str(), true);
    super::limits::write_metadata(out, report, 12);
    let _ = writeln!(
        out,
        "            \"modeledPrefixBytes\": {},",
        report.budget.modeled_prefix_bytes
    );
    let _ = writeln!(
        out,
        "            \"estTotalSaveBytes\": {},",
        report.budget.est_total_save_bytes
    );
    let _ = writeln!(
        out,
        "            \"estOnDemandSaveBytes\": {},",
        report.budget.est_on_demand_save_bytes
    );
    let _ = writeln!(
        out,
        "            \"suppressedCount\": {},",
        report.suppressed_count
    );
    out.push_str("            \"unmeasuredSources\": [");
    for (i, src) in report.unmeasured_sources.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        escape_json_str(src, out);
    }
    out.push_str("]\n");
    out.push_str("          }\n");
    out.push_str("        }\n");
    out.push_str("      ]");
}

fn write_skip_notification(out: &mut String, sk: &SkipEntry) {
    let level = if sk.security_relevant {
        "error"
    } else {
        "note"
    };
    out.push_str("            {\n");
    out.push_str("              \"descriptor\": {\n");
    write_str_field(out, 16, "id", sk.code.as_str(), false);
    out.push_str("              },\n");
    write_str_field(out, 14, "level", level, true);
    out.push_str("              \"message\": {\n");
    write_str_field(out, 16, "text", &sk.reason, false);
    out.push_str("              },\n");
    if let Some(ref f) = sk.file {
        out.push_str("              \"locations\": [\n");
        out.push_str("                {\n");
        out.push_str("                  \"physicalLocation\": {\n");
        out.push_str("                    \"artifactLocation\": {\n");
        write_str_field(out, 22, "uri", &encode_sarif_uri(f), false);
        out.push_str("                    }\n");
        out.push_str("                  }\n");
        out.push_str("                }\n");
        out.push_str("              ],\n");
    }
    out.push_str("              \"properties\": {\n");
    let _ = writeln!(
        out,
        "                \"securityRelevant\": {}",
        sk.security_relevant
    );
    out.push_str("              }\n");
    out.push_str("            }");
}

fn write_result(out: &mut String, report: &ScanReport, f: &Finding, rule_idx: usize) {
    let level = match f.severity {
        Severity::Error => "error",
        Severity::Warn => "warning",
        Severity::Info => "note",
    };

    out.push_str("        {\n");
    write_str_field(out, 10, "ruleId", &f.rule_id, true);
    let _ = writeln!(out, "          \"ruleIndex\": {rule_idx},");
    write_str_field(out, 10, "level", level, true);

    // message
    let full_msg = if f.suggestion.is_empty() {
        f.message.clone()
    } else {
        format!("{} Fix: {}", f.message, f.suggestion)
    };
    out.push_str("          \"message\": {\n");
    write_str_field(out, 12, "text", &full_msg, false);
    out.push_str("          },\n");

    // locations
    out.push_str("          \"locations\": [\n");
    if let Some(ref file) = f.file {
        out.push_str("            {\n");
        write_physical_location(out, 14, file, f.range);
        out.push_str("            }\n");
    } else {
        let fq = format!("{}:{}", report.runtime.as_str(), f.layer.as_str());
        out.push_str("            {\n");
        out.push_str("              \"logicalLocations\": [\n");
        out.push_str("                {\n");
        write_str_field(out, 18, "name", "<aggregate>", true);
        write_str_field(out, 18, "fullyQualifiedName", &fq, true);
        write_str_field(out, 18, "kind", "module", false);
        out.push_str("                }\n");
        out.push_str("              ]\n");
        out.push_str("            }\n");
    }
    out.push_str("          ],\n");

    // relatedLocations (only emitted if non-empty or always array — SARIF allows array)
    if !f.related_locations.is_empty() {
        out.push_str("          \"relatedLocations\": [\n");
        for (idx, rel) in f.related_locations.iter().enumerate() {
            write_related_location(out, idx + 1, rel);
            if idx + 1 < f.related_locations.len() {
                out.push_str(",\n");
            } else {
                out.push('\n');
            }
        }
        out.push_str("          ],\n");
    }

    // partialFingerprints (secret-free FNV-1a semantic fingerprint)
    out.push_str("          \"partialFingerprints\": {\n");
    write_str_field(out, 12, "acg/v1", &f.fingerprint, false);
    out.push_str("          },\n");

    // suppressions
    if f.suppressed {
        let kind = if is_r09_rule(&f.rule_id) {
            "external"
        } else {
            "inSource"
        };
        out.push_str("          \"suppressions\": [\n");
        out.push_str("            {\n");
        write_str_field(out, 14, "kind", kind, false);
        out.push_str("            }\n");
        out.push_str("          ],\n");
    }

    // properties
    out.push_str("          \"properties\": {\n");
    write_str_field(out, 12, "category", f.category.as_str(), true);
    write_str_field(out, 12, "layer", f.layer.as_str(), true);
    let _ = writeln!(out, "            \"matchedBytes\": {},", f.matched_bytes);
    let _ = writeln!(out, "            \"estSaveBytes\": {},", f.est_save_bytes);
    write_str_field(out, 12, "savingsScope", f.savings_scope.as_str(), true);
    write_str_field(out, 12, "suggestion", &f.suggestion, false);
    out.push_str("          }\n");
    out.push_str("        }");
}

fn write_related_location(out: &mut String, id: usize, rel: &RelatedLocation) {
    out.push_str("            {\n");
    let _ = writeln!(out, "              \"id\": {id},");
    write_physical_location_with_comma(out, 14, &rel.file, rel.range);
    out.push_str("              \"message\": {\n");
    write_str_field(out, 16, "text", &rel.message, false);
    out.push_str("              }\n");
    out.push_str("            }");
}

fn write_physical_location(out: &mut String, indent: usize, file: &str, range: Option<Range>) {
    write_physical_location_inner(out, indent, file, range, false);
}

fn write_physical_location_with_comma(
    out: &mut String,
    indent: usize,
    file: &str,
    range: Option<Range>,
) {
    write_physical_location_inner(out, indent, file, range, true);
}

fn write_physical_location_inner(
    out: &mut String,
    indent: usize,
    file: &str,
    range: Option<Range>,
    trailing_comma: bool,
) {
    let pad = " ".repeat(indent);
    let pad2 = " ".repeat(indent + 2);
    let pad4 = " ".repeat(indent + 4);
    let _ = writeln!(out, "{pad}\"physicalLocation\": {{");
    let _ = writeln!(out, "{pad2}\"artifactLocation\": {{");
    write_str_field(out, indent + 4, "uri", &encode_sarif_uri(file), false);
    if let Some(r) = range {
        let _ = writeln!(out, "{pad2}}},");
        let _ = writeln!(out, "{pad2}\"region\": {{");
        let _ = writeln!(out, "{pad4}\"startLine\": {},", r.start_line.max(1));
        let _ = writeln!(out, "{pad4}\"endLine\": {},", r.end_line.max(1));
        let _ = writeln!(out, "{pad4}\"startColumn\": {},", r.start_col.max(1));
        // SARIF 2.1.0 §3.30.8: endColumn is 1-based exclusive unicodeCodePoints
        let end_col = r.end_col.max(r.start_col.max(1));
        let _ = writeln!(out, "{pad4}\"endColumn\": {end_col}");
        let _ = writeln!(out, "{pad2}}}");
    } else {
        let _ = writeln!(out, "{pad2}}}");
    }
    if trailing_comma {
        let _ = writeln!(out, "{pad}}},");
    } else {
        let _ = writeln!(out, "{pad}}}");
    }
}

/// Percent-encodes relative POSIX paths for SARIF `artifactLocation.uri` (RFC 3986).
fn encode_sarif_uri(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    let mut out = String::with_capacity(normalized.len());
    for b in normalized.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                out.push(b as char);
            }
            _ => {
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}
