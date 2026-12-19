use std::fmt::Write;

use crate::model::ScanReport;

/// Renders a deterministic, escaped GitHub/GitLab-safe Markdown PR report.
pub fn render_markdown(report: &ScanReport) -> String {
    let mut out = String::with_capacity(4096);

    let active = super::active_findings(report);
    let [err_cnt, warn_cnt, info_cnt] = super::severity_counts(active.clone());

    let _ = writeln!(
        out,
        "## acg Report (`{}` / `{}`)\n",
        escape_md_inline(report.runtime.as_str()),
        escape_md_inline(&report.runtime_profile)
    );

    let _ = writeln!(
        out,
        "- **Tool Version:** `{}`",
        escape_md_inline(&report.tool_version)
    );
    let _ = writeln!(
        out,
        "- **Completeness:** `{}`",
        escape_md_inline(report.completeness.as_str())
    );
    let _ = writeln!(
        out,
        "- **Findings:** `{err_cnt}` error, `{warn_cnt}` warn, `{info_cnt}` info (`{}` suppressed, `{}` skips)\n",
        report.suppressed_count,
        report.skips.len()
    );

    super::limits::write_notice(&mut out, report);
    // Budget table
    let b = &report.budget;
    let sc = &report.scenarios;
    out.push_str("### Budget Summary\n\n");
    out.push_str("| Metric | Value |\n");
    out.push_str("|---|---:|\n");
    let _ = writeln!(
        out,
        "| Modeled Prefix Bytes | {} B |",
        b.modeled_prefix_bytes
    );
    let _ = writeln!(
        out,
        "| Cold Proxy Tokens / Turn ({}) | ~{} tok ({:.2}% of {}) |",
        escape_md_cell(&sc.proxy_tokenizer),
        sc.cold_proxy_tokens_per_turn,
        sc.window_percent_scenario,
        sc.window_tokens_scenario
    );
    for (label, bytes) in [
        ("Rule Bytes", b.rule_bytes),
        ("Import Bytes", b.import_bytes),
        ("Active Skill Modeled Bytes", b.active_skill_modeled_bytes),
        ("Agent Modeled Bytes", b.agent_modeled_bytes),
        ("On-Demand Body Bytes", b.on_demand_body_bytes),
        ("Est. Prefix Savings (dedup)", b.est_total_save_bytes),
        ("Est. On-Demand Savings (dedup)", b.est_on_demand_save_bytes),
    ] {
        let _ = writeln!(out, "| {label} | {bytes} B |");
    }
    let _ = writeln!(
        out,
        "| Active MCP Servers | {} (deferred: {}) |",
        b.mcp_configured_active_count, b.mcp_deferred_by_default
    );
    let _ = writeln!(
        out,
        "| MCP Static Est. Token Range | {}..{} tok |\n",
        b.mcp_static_est_token_range[0], b.mcp_static_est_token_range[1]
    );

    // Baseline comparison table
    if let Some(ref cmp) = report.compare {
        out.push_str("### Baseline Diff\n\n");
        out.push_str("| Field | Delta / Value |\n");
        out.push_str("|---|---:|\n");
        let _ = writeln!(
            out,
            "| Baseline File | {} (v{}) |",
            escape_md_cell(&cmp.baseline_file),
            escape_md_cell(&cmp.baseline_schema_version)
        );
        let _ = writeln!(
            out,
            "| Modeled Prefix Delta | {:+} B |",
            cmp.modeled_prefix_bytes_delta
        );
        let _ = writeln!(
            out,
            "| Daily Proxy Tokens Delta | {:+} tok/day |",
            cmp.daily_proxy_tokens_delta
        );
        let _ = writeln!(
            out,
            "| Findings Added / Removed / Persisted | +{} / -{} / {} |\n",
            cmp.findings_added, cmp.findings_removed, cmp.findings_persisted
        );
    }

    // Active findings table
    out.push_str("### Findings\n\n");
    if err_cnt + warn_cnt + info_cnt == 0 {
        out.push_str("No active findings.\n");
    } else {
        out.push_str("| Severity | Rule | Location | Message | Fix |\n");
        out.push_str("|---|---|---|---|---|\n");
        for f in active {
            let loc = match (&f.file, f.range) {
                (Some(path), Some(r)) => format!("{path}:{}:{}", r.start_line, r.start_col),
                (Some(path), None) => path.clone(),
                (None, _) => "<aggregate>".to_string(),
            };
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} |",
                escape_md_cell(f.severity.as_str()),
                escape_md_cell(&f.rule_id),
                escape_md_cell(&loc),
                escape_md_cell(&f.message),
                escape_md_cell(&f.suggestion)
            );
        }
    }

    // Skips table
    if !report.skips.is_empty() {
        out.push_str("\n### Skips\n\n");
        out.push_str("| Security | Code | File | Reason |\n");
        out.push_str("|---|---|---|---|\n");
        for sk in &report.skips {
            let sec = if sk.security_relevant { "yes" } else { "no" };
            let file = sk.file.as_deref().unwrap_or("<global>");
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} |",
                sec,
                escape_md_cell(sk.code.as_str()),
                escape_md_cell(file),
                escape_md_cell(&sk.reason)
            );
        }
    }

    // Unmeasured sources
    if !report.unmeasured_sources.is_empty() {
        out.push_str("\n### Unmeasured Sources\n\n");
        for src in &report.unmeasured_sources {
            let _ = writeln!(out, "- {}", escape_md_cell(src));
        }
    }

    out
}

/// Escapes arbitrary repo-derived strings for safe placement inside a Markdown table cell,
/// stripping C0/ESC/DEL control characters to prevent terminal escape injection.
pub fn escape_md_cell(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        let cp = ch as u32;
        match ch {
            '\r' | '\n' => out.push(' '),
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '`' => out.push_str("\\`"),
            '*' => out.push_str("\\*"),
            '_' => out.push_str("\\_"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            _ if (cp < 0x20 && ch != '\t') || cp == 0x7f => {}
            _ => out.push(ch),
        }
    }
    out
}

fn escape_md_inline(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let cp = ch as u32;
        match ch {
            '`' | '\r' | '\n' => out.push(' '),
            _ if (cp < 0x20 && ch != '\t') || cp == 0x7f => {}
            _ => out.push(ch),
        }
    }
    out
}
