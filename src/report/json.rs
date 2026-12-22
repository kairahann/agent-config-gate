use std::fmt::Write;

use crate::model::{AppError, Finding, Range, RelatedLocation, ScanReport, SkipEntry};
use crate::parse::json::escape_json_str;

pub fn render_json_v1(report: &ScanReport) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("{\n");
    write_str_field(&mut out, 2, "schemaVersion", &report.schema_version, true);
    write_str_field(&mut out, 2, "toolVersion", &report.tool_version, true);
    write_str_field(&mut out, 2, "runtime", report.runtime.as_str(), true);
    write_str_field(&mut out, 2, "runtimeProfile", &report.runtime_profile, true);
    write_str_field(&mut out, 2, "pathBase", report.path_base.as_str(), true);
    write_str_field(
        &mut out,
        2,
        "completeness",
        report.completeness.as_str(),
        true,
    );

    super::limits::write_metadata(&mut out, report, 2);
    write_array(
        &mut out,
        "  ",
        "unmeasuredSources",
        &report.unmeasured_sources,
        |out, src| {
            out.push_str("    ");
            escape_json_str(src, out);
        },
    );
    write_array(&mut out, "  ", "skips", &report.skips, write_skip);

    let _ = writeln!(out, "  \"suppressedCount\": {},", report.suppressed_count);

    // budget
    let b = &report.budget;
    out.push_str("  \"budget\": {\n");
    for (field, value) in [
        ("modeledPrefixBytes", b.modeled_prefix_bytes),
        ("normalizedFmBytes", b.normalized_fm_bytes),
        ("rawFileBytes", b.raw_file_bytes),
        ("ruleBytes", b.rule_bytes),
        ("importBytes", b.import_bytes),
        ("activeSkillModeledBytes", b.active_skill_modeled_bytes),
        ("agentModeledBytes", b.agent_modeled_bytes),
        ("onDemandBodyBytes", b.on_demand_body_bytes),
        ("estTotalSaveBytes", b.est_total_save_bytes),
        ("estOnDemandSaveBytes", b.est_on_demand_save_bytes),
        ("mcpConfiguredActiveCount", b.mcp_configured_active_count),
    ] {
        let _ = writeln!(out, "    \"{field}\": {value},");
    }
    let _ = writeln!(
        out,
        "    \"mcpDeferredByDefault\": {},",
        b.mcp_deferred_by_default
    );
    let _ = writeln!(
        out,
        "    \"mcpStaticEstTokenRange\": [{}, {}]",
        b.mcp_static_est_token_range[0], b.mcp_static_est_token_range[1]
    );
    out.push_str("  },\n");

    // scenarios
    let sc = &report.scenarios;
    out.push_str("  \"scenarios\": {\n");
    write_str_field(&mut out, 4, "proxyTokenizer", &sc.proxy_tokenizer, true);
    let _ = writeln!(
        out,
        "    \"coldProxyTokensPerTurn\": {},",
        sc.cold_proxy_tokens_per_turn
    );
    let _ = writeln!(
        out,
        "    \"windowTokensScenario\": {},",
        sc.window_tokens_scenario
    );
    let _ = writeln!(
        out,
        "    \"windowPercentScenario\": {:.4}",
        sc.window_percent_scenario
    );
    out.push_str("  },\n");

    write_array(&mut out, "  ", "findings", &report.findings, write_finding);

    // compare
    match &report.compare {
        None => out.push_str("  \"compare\": null\n"),
        Some(cmp) => {
            out.push_str("  \"compare\": {\n");
            write_str_field(&mut out, 4, "baselineFile", &cmp.baseline_file, true);
            write_str_field(
                &mut out,
                4,
                "baselineSchemaVersion",
                &cmp.baseline_schema_version,
                true,
            );
            let _ = writeln!(
                out,
                "    \"modeledPrefixBytesDelta\": {},",
                cmp.modeled_prefix_bytes_delta
            );
            let _ = writeln!(out, "    \"findingsAdded\": {},", cmp.findings_added);
            let _ = writeln!(out, "    \"findingsRemoved\": {},", cmp.findings_removed);
            let _ = writeln!(
                out,
                "    \"findingsPersisted\": {},",
                cmp.findings_persisted
            );
            let _ = writeln!(
                out,
                "    \"findingsEscalated\": {},",
                cmp.findings_escalated
            );
            let _ = writeln!(
                out,
                "    \"dailyProxyTokensDelta\": {}",
                cmp.daily_proxy_tokens_delta
            );
            out.push_str("  }\n");
        }
    }

    out.push_str("}\n");
    out
}

pub fn render_error_json(err: &AppError) -> String {
    let mut out = String::new();
    out.push_str("{\n  \"error\": {\n");
    write_str_field(&mut out, 4, "code", err.code, true);
    write_str_field(&mut out, 4, "message", &err.message, false);
    out.push_str("  }\n}\n");
    out
}

fn write_array<T>(
    out: &mut String,
    indent: &str,
    key: &str,
    items: &[T],
    write_item: impl Fn(&mut String, &T),
) {
    let _ = write!(out, "{indent}\"{key}\": [");
    for (i, item) in items.iter().enumerate() {
        out.push_str(if i == 0 { "\n" } else { ",\n" });
        write_item(out, item);
    }
    if !items.is_empty() {
        out.push('\n');
        out.push_str(indent);
    }
    out.push_str("],\n");
}

fn write_skip(out: &mut String, skip: &SkipEntry) {
    out.push_str("    {\n");
    write_str_field(out, 6, "code", skip.code.as_str(), true);
    out.push_str("      \"file\": ");
    match &skip.file {
        Some(f) => escape_json_str(f, out),
        None => out.push_str("null"),
    }
    out.push_str(",\n");
    write_str_field(out, 6, "reason", &skip.reason, true);
    let _ = writeln!(
        out,
        "      \"securityRelevant\": {}",
        skip.security_relevant
    );
    out.push_str("    }");
}

fn write_finding(out: &mut String, f: &Finding) {
    out.push_str("    {\n");
    write_str_field(out, 6, "ruleId", &f.rule_id, true);
    write_str_field(out, 6, "fingerprint", &f.fingerprint, true);
    write_str_field(out, 6, "severity", f.severity.as_str(), true);
    write_str_field(out, 6, "category", f.category.as_str(), true);
    write_str_field(out, 6, "layer", f.layer.as_str(), true);

    out.push_str("      \"file\": ");
    match &f.file {
        Some(path) => escape_json_str(path, out),
        None => out.push_str("null"),
    }
    out.push_str(",\n");

    out.push_str("      \"range\": ");
    match f.range {
        Some(r) => write_range_inline(out, r),
        None => out.push_str("null"),
    }
    out.push_str(",\n");

    write_array(
        out,
        "      ",
        "relatedLocations",
        &f.related_locations,
        write_related_location,
    );

    let _ = writeln!(out, "      \"matchedBytes\": {},", f.matched_bytes);
    let _ = writeln!(out, "      \"estSaveBytes\": {},", f.est_save_bytes);
    write_str_field(out, 6, "savingsScope", f.savings_scope.as_str(), true);
    write_str_field(out, 6, "message", &f.message, true);
    write_str_field(out, 6, "suggestion", &f.suggestion, true);
    let _ = writeln!(out, "      \"suppressed\": {}", f.suppressed);
    out.push_str("    }");
}

fn write_related_location(out: &mut String, loc: &RelatedLocation) {
    out.push_str("        {\n");
    write_str_field(out, 10, "file", &loc.file, true);
    out.push_str("          \"range\": ");
    match loc.range {
        Some(r) => write_range_inline(out, r),
        None => out.push_str("null"),
    }
    out.push_str(",\n");
    write_str_field(out, 10, "message", &loc.message, false);
    out.push_str("        }");
}

fn write_range_inline(out: &mut String, r: Range) {
    let _ = write!(
        out,
        "{{ \"startLine\": {}, \"endLine\": {}, \"startCol\": {}, \"endCol\": {} }}",
        r.start_line, r.end_line, r.start_col, r.end_col
    );
}

pub(super) fn write_str_field(
    out: &mut String,
    indent: usize,
    key: &str,
    val: &str,
    trailing_comma: bool,
) {
    for _ in 0..indent {
        out.push(' ');
    }
    escape_json_str(key, out);
    out.push_str(": ");
    escape_json_str(val, out);
    if trailing_comma {
        out.push(',');
    }
    out.push('\n');
}
